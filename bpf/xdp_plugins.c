//go:build ignore
/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */

/*
 * Dynamic hot-pluggable eBPF XDP kernel modules for syn4ps3 v2_plugins[].
 *
 * Each SEC("xdp") program below is independently verified and hot-loaded at runtime
 * into any slot (0..7) of v2_plugins (BPF_MAP_TYPE_PROG_ARRAY) via MapReplacements
 * sharing the live node's v2_plugin_cfg_map, v2_ctrl_map, and v2_runtime_map —
 * zero XDP detach/restart.
 *
 * Capabilities:
 *   - Live per-slot telemetry (atomic hits, anomaly_hits, Q8 EWMA score, last_score)
 *   - Autonomous in-kernel model adaptation: when anomaly_hits >= adapt_thresh,
 *     plugins tighten v2_runtime_map[model_id].dyn_conf_thresh under bpf_spin_lock
 *   - Cryptographic return-path auth: full-reply domain-separated SipHash-2-4 MAC in body[24..31]
 */

#include "bpf_compat.h"
#include "v2_core.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, V2_MAX_PLUGINS);
    __type(key, __u32);
    __type(value, struct v2_plugin_cfg);
} v2_plugin_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, V2_MAX_MODELS);
    __type(key, __u32);
    __type(value, struct v2_model_ctrl);
} v2_ctrl_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, V2_MAX_MODELS);
    __type(key, __u32);
    __type(value, struct v2_runtime_state);
} v2_runtime_map SEC(".maps");

static __always_inline int plug_parse_packet(struct xdp_md *ctx,
                                             struct ethhdr **eth_out,
                                             struct iphdr **ip_out,
                                             struct udphdr **udp_out,
                                             struct v2_msg **msg_out) {
    void *data     = (void *)(long)BPF_CORE_READ(ctx, data);
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);

    struct ethhdr *eth;
    void *l3;
    __be16 proto;
    if (syn_parse_eth_l3(data, data_end, &eth, &l3, &proto) < 0 || proto != bpf_htons(ETH_P_IP))
        return -1;
    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl != 5 || ip->protocol != IPPROTO_UDP)
        return -1;
    if ((ip->frag_off & bpf_htons(0x3FFF)) != 0)
        return -1;
    if (syn_is_invalid_unicast_ipv4(ip->saddr) || syn_is_invalid_unicast_ipv4(ip->daddr))
        return -1;
    struct udphdr *udp = (void *)(ip + 1);
    __u16 ulen = 0;
    if ((void *)(udp + 1) > data_end || udp->dest != bpf_htons(V2_PORT))
        return -1;
    ulen = bpf_ntohs(udp->len);
    if (ulen != sizeof(*udp) + sizeof(struct v2_msg) || bpf_ntohs(ip->tot_len) != sizeof(*ip) + ulen)
        return -1;
    struct v2_msg *msg = (void *)(udp + 1);
    if ((void *)(msg + 1) > data_end || msg->magic != bpf_htonl(V2_MAGIC) ||
        msg->version != V2_VERSION || msg->opcode != V2_OP_PLUGIN_EXEC)
        return -1;

    *eth_out = eth;
    *ip_out  = ip;
    *udp_out = udp;
    *msg_out = msg;
    return 0;
}

static __always_inline void plug_write_be32(__u8 *dst, __u32 v) {
    dst[0] = (__u8)(v >> 24);
    dst[1] = (__u8)(v >> 16);
    dst[2] = (__u8)(v >> 8);
    dst[3] = (__u8)(v);
}

static __always_inline void plug_write_be64(__u8 *dst, __u64 v) {
    plug_write_be32(dst, (__u32)(v >> 32));
    plug_write_be32(dst + 4, (__u32)(v));
}

struct plug_sip_ctx {
    struct v2_sip_state st;
    const __u8         *base;
    const void         *data_end;
};

static long plug_sip_tail_cb(__u64 idx, void *ctx) {
    struct plug_sip_ctx *c = ctx;
    if (idx >= 28ULL)
        return 1;
    const __u8 *p = c->base + (idx * 8ULL);
    if ((const void *)(p + 8) > c->data_end)
        return 1;
    v2_sip_compress(&c->st, v2_load_le64(p));
    return 0;
}

/* Sign full XDP_TX reply (V2_DOMAIN_REPLY || hdr || ack+magic || body[0..23] || body[32..255]) into body[24..31]. */
static __always_inline void plug_sign_reply(struct xdp_md *ctx, struct v2_msg *msg) {
    __u32 mid = (__u32)(msg->model_id & (V2_MAX_MODELS - 1));
    struct v2_model_ctrl *ctrl = bpf_map_lookup_elem(&v2_ctrl_map, &mid);
    if (!ctrl || (ctrl->auth_k0 == 0 && ctrl->auth_k1 == 0)) {
        plug_write_be64(&msg->body[24], 0ULL);
        return;
    }
    __u8 hdr_blk[8];
    __u32 seq_host = bpf_ntohl(msg->seq);
    hdr_blk[0] = (__u8)(seq_host >> 24);
    hdr_blk[1] = (__u8)(seq_host >> 16);
    hdr_blk[2] = (__u8)(seq_host >> 8);
    hdr_blk[3] = (__u8)(seq_host);
    hdr_blk[4] = msg->opcode;
    hdr_blk[5] = msg->model_id;
    hdr_blk[6] = msg->batch_len;
    hdr_blk[7] = msg->version;

    __u8 ack_blk[8];
    __u32 ack_host   = bpf_ntohl(msg->ack);
    __u32 magic_host = bpf_ntohl(msg->magic);
    ack_blk[0] = (__u8)(ack_host >> 24);
    ack_blk[1] = (__u8)(ack_host >> 16);
    ack_blk[2] = (__u8)(ack_host >> 8);
    ack_blk[3] = (__u8)(ack_host);
    ack_blk[4] = (__u8)(magic_host >> 24);
    ack_blk[5] = (__u8)(magic_host >> 16);
    ack_blk[6] = (__u8)(magic_host >> 8);
    ack_blk[7] = (__u8)(magic_host);

    struct plug_sip_ctx sctx = {
        .base     = &msg->body[32],
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
    };
    v2_sip_init_domain(&sctx.st, ctrl->auth_k0, ctrl->auth_k1, V2_DOMAIN_REPLY);
    v2_sip_compress(&sctx.st, v2_load_le64(hdr_blk));
    v2_sip_compress(&sctx.st, v2_load_le64(ack_blk));
    v2_sip_compress(&sctx.st, v2_load_le64(&msg->body[0]));
    v2_sip_compress(&sctx.st, v2_load_le64(&msg->body[8]));
    v2_sip_compress(&sctx.st, v2_load_le64(&msg->body[16]));
    (void)bpf_loop(28, plug_sip_tail_cb, &sctx, 0);

    __u64 mac = v2_sip_finish(&sctx.st, 272ULL);
    plug_write_be64(&msg->body[24], mac);
}

/*
 * Autonomous in-kernel plugin-to-model feedback:
 * atomically updates hits/anomaly_hits + Q8 EWMA and, when anomaly_hits crosses
 * adapt_thresh, tightens v2_runtime_map[model_id].dyn_conf_thresh under bpf_spin_lock.
 */
static __always_inline __u8 plug_record_telemetry(struct v2_plugin_cfg *cfg,
                                                  __u32 model_id,
                                                  __u32 score,
                                                  int is_anomaly) {
    if (!cfg)
        return 0;
    __sync_fetch_and_add(&cfg->hits, 1);
    __u32 hits = cfg->hits;
    cfg->last_score = score;
    __u32 scaled = score << 8;
    if (hits <= 1)
        cfg->ewma_score = scaled;
    else
        cfg->ewma_score = (cfg->ewma_score * 7U + scaled) >> 3;

    if (!is_anomaly)
        return 0;

    __sync_fetch_and_add(&cfg->anomaly_hits, 1);
    __u32 anom = cfg->anomaly_hits;
    __u32 thresh = cfg->adapt_thresh;
    if (thresh == 0 || anom < thresh)
        return 0;

    /* Trigger every adapt_thresh anomalies to progressively tighten confidence gate */
    if ((anom % thresh) != 0)
        return 0;

    __u32 mid = model_id & (V2_MAX_MODELS - 1);
    struct v2_model_ctrl *ctrl = bpf_map_lookup_elem(&v2_ctrl_map, &mid);
    struct v2_runtime_state *rt = bpf_map_lookup_elem(&v2_runtime_map, &mid);
    if (!ctrl || !rt)
        return 0;

    __u32 step = cfg->adapt_step;
    if (step == 0)
        step = 16;
    __u8 base_th = ctrl->conf_threshold;
    bpf_spin_lock(&rt->lock);
    __u32 cur_th = rt->dyn_conf_thresh > base_th ? (__u32)rt->dyn_conf_thresh : (__u32)base_th;
    __u32 next_th = cur_th + step;
    if (next_th > 220U)
        next_th = 220U;
    rt->dyn_conf_thresh = (__u8)next_th;
    bpf_spin_unlock(&rt->lock);

    __sync_fetch_and_add(&cfg->adapt_events, 1);
    return 1;
}

struct plug_csum_ctx {
    const __u8 *base;
    const void *data_end;
    __u32       sum;
};

static long plug_csum_cb(__u64 idx, void *ctx) {
    struct plug_csum_ctx *c = ctx;
    if (idx >= (V2_FRAME_SIZE / 2))
        return 1;
    const __u8 *p = c->base + (idx * 2ULL);
    if ((const void *)(p + 2) > c->data_end)
        return 1;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    c->sum += (__u32)p[0] | ((__u32)p[1] << 8);
#else
    c->sum += ((__u32)p[0] << 8) | (__u32)p[1];
#endif
    return 0;
}

static __always_inline void plug_reply_tx(struct xdp_md *ctx,
                                          struct ethhdr *eth,
                                          struct iphdr *ip,
                                          struct udphdr *udp,
                                          struct v2_msg *msg) {
    msg->ack    = msg->seq;
    msg->opcode = V2_OP_PLUGIN_EXEC | V2_OP_RESP_BIT;
    plug_sign_reply(ctx, msg);

    __u8 tmp_mac[ETH_ALEN];
#pragma unroll
    for (int i = 0; i < ETH_ALEN; i++) {
        tmp_mac[i] = eth->h_dest[i];
        eth->h_dest[i] = eth->h_source[i];
        eth->h_source[i] = tmp_mac[i];
    }
    __be32 tmp_ip = ip->saddr;
    ip->saddr     = ip->daddr;
    ip->daddr     = tmp_ip;
    ip->frag_off  = 0;
    ip->ttl       = 64;
    ip->check     = 0;
    ip->check     = v2_ipv4_csum(ip);

    __be16 tmp_port = udp->source;
    udp->source     = udp->dest;
    udp->dest       = tmp_port;
    udp->check      = 0;

    __u32 sum = 0;
    sum += (ip->saddr & 0xFFFFU) + (ip->saddr >> 16);
    sum += (ip->daddr & 0xFFFFU) + (ip->daddr >> 16);
    sum += bpf_htons(IPPROTO_UDP);
    sum += udp->len;
    sum += udp->source;
    sum += udp->dest;
    sum += udp->len;

    struct plug_csum_ctx lctx = {
        .base     = (const __u8 *)msg,
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .sum      = sum,
    };
    (void)bpf_loop(V2_FRAME_SIZE / 2, plug_csum_cb, &lctx, 0);
    sum = lctx.sum;
    sum = (sum & 0xFFFFU) + (sum >> 16);
    sum = (sum & 0xFFFFU) + (sum >> 16);
    __u16 res = (__u16)(~sum);
    udp->check = res == 0 ? (__sum16)0xFFFF : (__sum16)res;
}

/* ==================== PLUGIN 0: Wire-Speed Byte Entropy & Payload Classifier ==================== */
struct entropy_ctx {
    const __u8 *base;
    const void *data_end;
    __u32       len;
    __u32       printable;
    __u32       highbit;
    __u32       zeros;
    __u32       transitions;
    __u8        prev;
};

static long entropy_cb(__u64 idx, void *ctx) {
    struct entropy_ctx *c = ctx;
    if (idx >= c->len || idx >= V2_SWARM_OPERAND_MAX)
        return 1;
    const __u8 *p = c->base + idx;
    if ((const void *)(p + 1) > c->data_end)
        return 1;
    __u8 b = *p;
    if (b == 0)
        c->zeros++;
    else if (b >= 0x20 && b <= 0x7e)
        c->printable++;
    else if (b >= 0x80)
        c->highbit++;
    if (idx > 0 && b != c->prev)
        c->transitions++;
    c->prev = b;
    return 0;
}

SEC("xdp")
int mod_entropy_probe(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct v2_msg *msg;
    if (plug_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0)
        return XDP_PASS;

    __u32 slot = (__u32)(msg->batch_len & (V2_MAX_PLUGINS - 1));
    struct v2_plugin_cfg *cfg = bpf_map_lookup_elem(&v2_plugin_cfg_map, &slot);

    __u32 plen = ((__u32)msg->body[12] << 8) | (__u32)msg->body[13];
    if (plen == 0 || plen > V2_SWARM_OPERAND_MAX)
        plen = V2_SWARM_OPERAND_MAX;

    struct entropy_ctx ectx = {
        .base     = &msg->body[V2_SWARM_OPERAND_OFF],
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .len      = plen,
    };
    (void)bpf_loop(V2_SWARM_OPERAND_MAX, entropy_cb, &ectx, 0);

    /* Integer entropy score in [0..255]: blends transition rate + high-bit density */
    __u32 trans_pct = (plen > 1) ? ((ectx.transitions * 160U) / (plen - 1)) : 0;
    __u32 high_pct  = (plen > 0) ? ((ectx.highbit * 160U) / plen) : 0;
    __u32 score     = trans_pct + high_pct;
    if (score > 255U)
        score = 255U;

    __u32 hi_cutoff = 180U;
    if (cfg && cfg->param0 > 0 && cfg->param0 <= 255U)
        hi_cutoff = cfg->param0;

    int is_anom = (score >= hi_cutoff) ? 1 : 0;
    __u8 adapted = plug_record_telemetry(cfg, msg->model_id, score, is_anom);

    msg->body[0] = 1; /* plugin_id = mod_entropy_probe */
    msg->body[1] = (__u8)slot;
    msg->body[2] = (__u8)score;
    msg->body[3] = (__u8)((is_anom ? 1 : 0) | (adapted ? 0x80 : 0));
    plug_write_be32(&msg->body[4],  plen);
    plug_write_be32(&msg->body[8],  ectx.printable);
    plug_write_be32(&msg->body[12], ectx.highbit);
    plug_write_be32(&msg->body[16], ectx.zeros);
    plug_write_be32(&msg->body[20], ectx.transitions);

    plug_reply_tx(ctx, eth, ip, udp, msg);
    return XDP_TX;
}

/* ==================== PLUGIN 1: Wire-Speed Keyed XOR Transform + FNV-1a 64-bit Hash ==================== */
struct xor_ctx {
    __u8       *base;
    const void *data_end;
    __u32       len;
    __u8        key;
    __u64       fnv;
};

static long xor_cb(__u64 idx, void *ctx) {
    struct xor_ctx *c = ctx;
    if (idx >= c->len || idx >= V2_SWARM_OPERAND_MAX)
        return 1;
    __u8 *p = c->base + idx;
    if ((const void *)(p + 1) > c->data_end)
        return 1;
    __u8 out_b = (*p) ^ c->key;
    *p = out_b;
    c->fnv ^= (__u64)out_b;
    c->fnv *= 1099511628211ULL;
    return 0;
}

SEC("xdp")
int mod_xor_cipher(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct v2_msg *msg;
    if (plug_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0)
        return XDP_PASS;

    __u32 slot = (__u32)(msg->batch_len & (V2_MAX_PLUGINS - 1));
    struct v2_plugin_cfg *cfg = bpf_map_lookup_elem(&v2_plugin_cfg_map, &slot);
    __u8 key = 0x5A;
    if (cfg && cfg->param0 != 0)
        key = (__u8)(cfg->param0 & 0xFFU);

    __u32 plen = ((__u32)msg->body[12] << 8) | (__u32)msg->body[13];
    if (plen == 0 || plen > V2_SWARM_OPERAND_MAX)
        plen = V2_SWARM_OPERAND_MAX;

    struct xor_ctx xctx = {
        .base     = &msg->body[V2_SWARM_OPERAND_OFF],
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .len      = plen,
        .key      = key,
        .fnv      = 14695981039346656037ULL,
    };
    (void)bpf_loop(V2_SWARM_OPERAND_MAX, xor_cb, &xctx, 0);

    plug_record_telemetry(cfg, msg->model_id, plen, 0);

    msg->body[0] = 2; /* plugin_id = mod_xor_cipher */
    msg->body[1] = (__u8)slot;
    msg->body[2] = key;
    msg->body[3] = 0;
    plug_write_be32(&msg->body[4], plen);
    plug_write_be64(&msg->body[8], xctx.fnv);
    plug_write_be64(&msg->body[16], 0);

    plug_reply_tx(ctx, eth, ip, udp, msg);
    return XDP_TX;
}

/* ==================== PLUGIN 2: Ad-Hoc Wire-Speed Dual-Signature 4-Byte DPI Guard ==================== */
struct pattern_ctx {
    const __u8 *base;
    const void *data_end;
    __u32       len;
    __u32       pat;
    __u32       win;
    __u32       matches;
    __u32       first_off;
};

static long pattern_cb(__u64 idx, void *ctx) {
    struct pattern_ctx *c = ctx;
    if (idx >= c->len || idx >= V2_SWARM_OPERAND_MAX)
        return 1;
    const __u8 *p = c->base + idx;
    if ((const void *)(p + 1) > c->data_end)
        return 1;
    c->win = (c->win << 8) | (__u32)(*p);
    if (idx >= 3 && c->win == c->pat) {
        if (c->matches == 0)
            c->first_off = (__u32)(idx - 3);
        c->matches++;
    }
    return 0;
}

SEC("xdp")
int mod_pattern_guard(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct v2_msg *msg;
    if (plug_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0)
        return XDP_PASS;

    __u32 slot = (__u32)(msg->batch_len & (V2_MAX_PLUGINS - 1));
    struct v2_plugin_cfg *cfg = bpf_map_lookup_elem(&v2_plugin_cfg_map, &slot);
    __u32 pat1 = 0x7f454c46U; /* default "\x7fELF" */
    __u32 pat2 = 0;
    __u32 drop_on_match = 0;
    if (cfg) {
        if (cfg->param0 != 0)
            pat1 = cfg->param0;
        drop_on_match = cfg->param1;
        pat2 = cfg->param2;
    }

    __u32 plen = ((__u32)msg->body[12] << 8) | (__u32)msg->body[13];
    if (plen == 0 || plen > V2_SWARM_OPERAND_MAX)
        plen = V2_SWARM_OPERAND_MAX;

    struct pattern_ctx pctx = {
        .base     = &msg->body[V2_SWARM_OPERAND_OFF],
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .len      = plen,
        .pat      = pat1,
    };
    (void)bpf_loop(V2_SWARM_OPERAND_MAX, pattern_cb, &pctx, 0);

    __u32 tot_matches = pctx.matches;
    __u32 first_off   = pctx.first_off;
    __u8  sig_mask    = (pctx.matches > 0) ? 1 : 0;

    if (pat2 != 0) {
        pctx.pat       = pat2;
        pctx.win       = 0;
        pctx.matches   = 0;
        pctx.first_off = 0;
        (void)bpf_loop(V2_SWARM_OPERAND_MAX, pattern_cb, &pctx, 0);
        if (pctx.matches > 0) {
            if (tot_matches == 0 || pctx.first_off < first_off)
                first_off = pctx.first_off;
            tot_matches += pctx.matches;
            sig_mask |= 2;
        }
    }

    __u8 adapted = plug_record_telemetry(cfg, msg->model_id, tot_matches, tot_matches > 0 ? 1 : 0);

    if (tot_matches > 0 && drop_on_match != 0)
        return XDP_DROP;

    msg->body[0] = 3; /* plugin_id = mod_pattern_guard */
    msg->body[1] = (__u8)slot;
    msg->body[2] = (tot_matches > 0) ? 1 : 0;
    msg->body[3] = (__u8)((adapted ? 0x80 : 0) | (sig_mask & 0x03));
    plug_write_be32(&msg->body[4],  tot_matches);
    plug_write_be32(&msg->body[8],  first_off);
    plug_write_be32(&msg->body[12], pat1);
    plug_write_be32(&msg->body[16], pat2);
    plug_write_be32(&msg->body[20], 0);

    plug_reply_tx(ctx, eth, ip, udp, msg);
    return XDP_TX;
}

/* ==================== PLUGIN 3: Precision Kernel Clock & CPU-Affinity Beacon ==================== */
SEC("xdp")
int mod_latency_beacon(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct v2_msg *msg;
    if (plug_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0)
        return XDP_PASS;

    __u32 slot = (__u32)(msg->batch_len & (V2_MAX_PLUGINS - 1));
    struct v2_plugin_cfg *cfg = bpf_map_lookup_elem(&v2_plugin_cfg_map, &slot);

    __u64 now   = bpf_ktime_get_ns();
    __u32 cpu   = bpf_get_smp_processor_id();
    __u32 ifidx = BPF_CORE_READ(ctx, ingress_ifindex);

    plug_record_telemetry(cfg, msg->model_id, cpu, 0);
    __u32 hits = cfg ? cfg->hits : 1;

    msg->body[0] = 4; /* plugin_id = mod_latency_beacon */
    msg->body[1] = (__u8)slot;
    msg->body[2] = 0;
    msg->body[3] = 0;
    plug_write_be64(&msg->body[4],  now);
    plug_write_be32(&msg->body[12], cpu);
    plug_write_be32(&msg->body[16], ifidx);
    plug_write_be32(&msg->body[20], hits);

    plug_reply_tx(ctx, eth, ip, udp, msg);
    return XDP_TX;
}

char _license[] SEC("license") = "Dual BSD/GPL";
