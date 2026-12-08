//go:build ignore

#include "bpf_compat.h"
#include "v2_core.h"

/* Tail-call program array indices */
#define V2_STAGE_L1 0
#define V2_STAGE_L2 1
#define V2_STAGE_L3 2
#define V2_STAGE_MAX 4

enum v2_stat_idx {
    V2_STAT_RX_VALID      = 0,
    V2_STAT_TX_OK         = 1,
    V2_STAT_POLICY_DROP   = 2,
    V2_STAT_TAIL_CALLS    = 3,
    V2_STAT_WEIGHT_UPDATE = 4,
    V2_STAT_AUTH_FAIL     = 5,
    V2_STAT_FLOW_PACKETS  = 6,
    V2_STAT_RING_EMIT     = 7,
    V2_STAT_RING_DROP     = 8,
    V2_STAT_ERR           = 9,
    V2_STAT_MAX           = 10,
};

struct v2_model_ctrl {
    __u32 active_slot;
    __u32 policy_mask;
    __u32 auth_token;
    __u32 update_seq;
};

/* Per-flow temporal state extracted live from passing L3/L4 traffic. */
struct v2_flow_state {
    __u64 pkt_count;
    __u64 byte_count;
    __u64 last_ts_ns;
    __u32 ewma_iat_us;
    __u32 ewma_len;
    __u32 tcp_count;
    __u32 udp_count;
    __u32 icmp_count;
    __u32 unique_port_xor;
    __u16 last_dport;
    __u16 port_changes;
    __u8  hist_idx;
    __u8  pad[3];
    __s8  recent_lens[16]; /* scaled packet lengths [-120..120] */
    __s8  recent_iats[16]; /* scaled log/clamped IATs [-120..120] */
};

/* Per-CPU scratchpad bridging tail-called MLP stages + batch accumulation. */
struct v2_scratch {
    __s8  inputs[V2_MAX_BATCH][V2_IN_DIM];
    __s8  h1[V2_H1_DIM];
    __s8  h2[V2_H2_DIM];
    __s8  batch_outs[V2_MAX_BATCH][V2_OUT_DIM];
    __u8  batch_preds[V2_MAX_BATCH];
    __u8  batch_confs[V2_MAX_BATCH];
    __u32 seq;
    __u32 src_ip;
    __u32 ingress_ifindex;
    __u16 src_port;
    __u8  opcode;
    __u8  model_id;
    __u8  active_slot;
    __u8  batch_len;
    __u8  batch_idx;
    __u8  pad;
    /* Flow summary attached when opcode == V2_OP_FLOW_INFER */
    __u64 flow_pkts;
    __u64 flow_bytes;
    __u32 flow_ewma_iat_us;
    __u32 flow_ewma_len;
    __u32 flow_port_changes;
    __u32 flow_pad;
};

struct v2_event {
    __u64 ts_ns;
    __u32 src_ip;
    __u32 seq;
    __u16 src_port;
    __u8  action;
    __u8  opcode;
    __u8  model_id;
    __u8  active_slot;
    __u8  pred_class;
    __u8  confidence;
    __s8  out[V2_OUT_DIM];
};

_Static_assert(sizeof(struct v2_event) == 32, "v2_event must be 32 bytes");

/* 8 concurrent models x 2 atomic double-buffered slots = 16 entries */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, V2_MAX_MODELS * 2);
    __type(key, __u32);
    __type(value, struct v2_model);
} v2_model_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, V2_MAX_MODELS);
    __type(key, __u32);
    __type(value, struct v2_model_ctrl);
} v2_ctrl_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct v2_luts);
} v2_lut_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct v2_scratch);
} v2_scratch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, V2_STAGE_MAX);
    __type(key, __u32);
    __type(value, __u32);
} v2_progs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct v2_flow_state);
} v2_flow_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, V2_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} v2_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} v2_events_rb SEC(".maps");

static __always_inline void v2_inc_stat(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&v2_stats_map, &idx);
    if (cnt)
        (*cnt)++;
}

static __always_inline __u64 v2_read_cpu_stat(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&v2_stats_map, &idx);
    return cnt ? *cnt : 0;
}

static __always_inline void v2_emit_event(__u32 src_ip, __u16 src_port, __u32 seq,
                                          __u8 action, __u8 opcode, __u8 model_id,
                                          __u8 slot, __u8 pred, __u8 conf,
                                          const __s8 out[V2_OUT_DIM]) {
    struct v2_event *ev = bpf_ringbuf_reserve(&v2_events_rb, sizeof(*ev), 0);
    if (!ev) {
        v2_inc_stat(V2_STAT_RING_DROP);
        return;
    }
    ev->ts_ns       = bpf_ktime_get_ns();
    ev->src_ip      = src_ip;
    ev->seq         = seq;
    ev->src_port    = src_port;
    ev->action      = action;
    ev->opcode      = opcode;
    ev->model_id    = model_id;
    ev->active_slot = slot;
    ev->pred_class  = pred;
    ev->confidence  = conf;
#pragma unroll
    for (int o = 0; o < V2_OUT_DIM; o++) {
        ev->out[o] = out[o];
    }
    bpf_ringbuf_submit(ev, 0);
    v2_inc_stat(V2_STAT_RING_EMIT);
}

static __always_inline int v2_parse_packet(struct xdp_md *ctx,
                                           struct ethhdr **eth_out,
                                           struct iphdr **ip_out,
                                           struct udphdr **udp_out,
                                           struct v2_msg **msg_out) {
    void *data     = (void *)(long)BPF_CORE_READ(ctx, data);
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;
    if (ip->version != 4 || ip->ihl != 5 || ip->protocol != IPPROTO_UDP)
        return -1;

    struct udphdr *udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > data_end)
        return -1;
    if (udp->dest != bpf_htons(V2_PORT))
        return -1;
    if (bpf_ntohs(udp->len) != sizeof(*udp) + sizeof(struct v2_msg))
        return -1;

    struct v2_msg *msg = (void *)(udp + 1);
    if ((void *)(msg + 1) > data_end)
        return -1;
    if (msg->magic != bpf_htonl(V2_MAGIC) || msg->version != V2_VERSION)
        return -1;

    *eth_out = eth;
    *ip_out  = ip;
    *udp_out = udp;
    *msg_out = msg;
    return 0;
}

/* bpf_loop callback for 272-byte v2_msg UDP checksum (136 x 16-bit words). */
struct csum_loop_ctx {
    const __u8 *base;
    const void *data_end;
    __u32       sum;
};

static long v2_csum_word_cb(__u64 idx, void *ctx) {
    struct csum_loop_ctx *c = ctx;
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

static __always_inline void v2_swap_and_csum(struct xdp_md *ctx,
                                             struct ethhdr *eth,
                                             struct iphdr *ip,
                                             struct udphdr *udp,
                                             struct v2_msg *msg) {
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

    /* Sum all 136 16-bit words of the 272-byte v2_msg via bpf_loop */
    struct csum_loop_ctx lctx = {
        .base     = (const __u8 *)msg,
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .sum      = sum,
    };
    bpf_loop(V2_FRAME_SIZE / 2, v2_csum_word_cb, &lctx, 0);

    sum = lctx.sum;
    sum = (sum & 0xFFFFU) + (sum >> 16);
    sum = (sum & 0xFFFFU) + (sum >> 16);
    __u16 res = (__u16)(~sum);
    udp->check = res == 0 ? (__sum16)0xFFFF : (__sum16)res;
}

/* Update live per-flow temporal telemetry on passing IPv4 background traffic. */
static __always_inline void v2_track_live_flow(struct xdp_md *ctx,
                                               const struct iphdr *ip) {
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);
    __u32 src_ip   = ip->saddr;
    __u64 now      = bpf_ktime_get_ns();
    __u32 pkt_len  = (__u32)bpf_ntohs(ip->tot_len);
    __u16 dport    = 0;

    if (ip->protocol == IPPROTO_UDP) {
        const struct udphdr *u = (const void *)(ip + 1);
        if ((const void *)(u + 1) <= data_end)
            dport = bpf_ntohs(u->dest);
    } else if (ip->protocol == IPPROTO_TCP) {
        const struct tcphdr *t = (const void *)(ip + 1);
        if ((const void *)(t + 1) <= data_end)
            dport = bpf_ntohs(t->dest);
    }

    __s32 len_feat = (__s32)(pkt_len >> 3) - 60;
    if (len_feat < -120)
        len_feat = -120;
    else if (len_feat > 120)
        len_feat = 120;

    struct v2_flow_state *fs = bpf_map_lookup_elem(&v2_flow_map, &src_ip);
    if (!fs) {
        struct v2_flow_state init = {};
        init.pkt_count      = 1;
        init.byte_count     = pkt_len;
        init.last_ts_ns     = now;
        init.ewma_len       = pkt_len;
        init.ewma_iat_us    = 1000;
        init.last_dport     = dport;
        init.hist_idx       = 1;
        init.recent_lens[0] = (__s8)len_feat;
        init.recent_iats[0] = 0;
        if (ip->protocol == IPPROTO_TCP)
            init.tcp_count = 1;
        else if (ip->protocol == IPPROTO_UDP)
            init.udp_count = 1;
        else if (ip->protocol == IPPROTO_ICMP)
            init.icmp_count = 1;
        bpf_map_update_elem(&v2_flow_map, &src_ip, &init, BPF_ANY);
        v2_inc_stat(V2_STAT_FLOW_PACKETS);
        return;
    }

    __u64 delta_us = (now > fs->last_ts_ns) ? ((now - fs->last_ts_ns) / 1000ULL) : 0;
    if (delta_us > 1000000ULL)
        delta_us = 1000000ULL;

    fs->pkt_count++;
    fs->byte_count += pkt_len;
    fs->last_ts_ns  = now;
    fs->ewma_len    = (fs->ewma_len * 7U + pkt_len) >> 3;
    fs->ewma_iat_us = (fs->ewma_iat_us * 7U + (__u32)delta_us) >> 3;

    if (ip->protocol == IPPROTO_TCP)
        fs->tcp_count++;
    else if (ip->protocol == IPPROTO_UDP)
        fs->udp_count++;
    else if (ip->protocol == IPPROTO_ICMP)
        fs->icmp_count++;

    if (dport != 0 && dport != fs->last_dport) {
        fs->port_changes++;
        fs->unique_port_xor ^= (__u32)dport;
        fs->last_dport = dport;
    }

    /* Scale IAT so high-rate burst (~0-200us) -> positive +100, idle -> negative -100 */
    __s32 iat_feat = 100 - (__s32)(delta_us >> 6);
    if (iat_feat < -120)
        iat_feat = -120;
    else if (iat_feat > 120)
        iat_feat = 120;

    __u8 idx = fs->hist_idx & 15U;
    fs->recent_lens[idx] = (__s8)len_feat;
    fs->recent_iats[idx] = (__s8)iat_feat;
    fs->hist_idx = (idx + 1U) & 15U;

    v2_inc_stat(V2_STAT_FLOW_PACKETS);
}

/* Convert live per-flow temporal state into a 64-feature int8 vector for the 3-layer MLP. */
static __always_inline void v2_flow_to_features(const struct v2_flow_state *fs,
                                                __s8 out_feat[V2_IN_DIM]) {
    __s32 rate_feat = 100 - (__s32)(fs->ewma_iat_us >> 5);
    __s32 len_feat  = (__s32)(fs->ewma_len >> 3) - 60;
    __s32 scan_feat = (__s32)(fs->port_changes << 2) - 40;
    __s32 vol_feat  = (__s32)(fs->pkt_count << 1) - 40;
    __s32 udp_bias  = (__s32)fs->udp_count - (__s32)fs->tcp_count;
    __s32 icmp_bias = (__s32)(fs->icmp_count << 2) - 20;

    /* Summary features [0..15] */
    out_feat[0]  = v2_clamp_s8(rate_feat);
    out_feat[1]  = v2_clamp_s8(len_feat);
    out_feat[2]  = v2_clamp_s8(scan_feat);
    out_feat[3]  = v2_clamp_s8(vol_feat);
    out_feat[4]  = v2_clamp_s8(udp_bias);
    out_feat[5]  = v2_clamp_s8(icmp_bias);
    out_feat[6]  = v2_clamp_s8((__s32)(fs->byte_count >> 9) - 40);
    out_feat[7]  = v2_clamp_s8((__s32)(fs->unique_port_xor & 0x7FU) - 64);
    out_feat[8]  = out_feat[0];
    out_feat[9]  = out_feat[1];
    out_feat[10] = out_feat[2];
    out_feat[11] = out_feat[3];
    out_feat[12] = out_feat[4];
    out_feat[13] = out_feat[5];
    out_feat[14] = out_feat[6];
    out_feat[15] = out_feat[7];

    /* Rolling 16-packet length history [16..31] + IAT history [32..47] + diffs [48..63] */
#pragma unroll
    for (int i = 0; i < 16; i++) {
        __s8 l = fs->recent_lens[i];
        __s8 t = fs->recent_iats[i];
        out_feat[16 + i] = l;
        out_feat[32 + i] = t;
        out_feat[48 + i] = v2_clamp_s8((__s32)t - (__s32)l);
    }
}

static __always_inline void write_be64(__u8 *dst, __u64 v) {
    dst[0] = (__u8)(v >> 56);
    dst[1] = (__u8)(v >> 48);
    dst[2] = (__u8)(v >> 40);
    dst[3] = (__u8)(v >> 32);
    dst[4] = (__u8)(v >> 24);
    dst[5] = (__u8)(v >> 16);
    dst[6] = (__u8)(v >> 8);
    dst[7] = (__u8)(v);
}

static __always_inline __u32 read_be32(const __u8 *src) {
    return ((__u32)src[0] << 24) |
           ((__u32)src[1] << 16) |
           ((__u32)src[2] << 8)  |
           ((__u32)src[3]);
}

/* bpf_loop callback copying 2928-byte v2_model in 8-byte words during atomic OP_WEIGHT_DELTA. */
struct model_copy_ctx {
    const __u64 *src;
    __u64       *dst;
};

static long v2_copy_model_cb(__u64 idx, void *ctx) {
    struct model_copy_ctx *c = ctx;
    if (idx >= (sizeof(struct v2_model) / 8))
        return 1;
    c->dst[idx] = c->src[idx];
    return 0;
}

/* ==================== STAGE 0: Entry & Multi-Opcode Dispatcher ==================== */
SEC("xdp")
int xdp_v2_entry(struct xdp_md *ctx) {
    void *data     = (void *)(long)BPF_CORE_READ(ctx, data);
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;
    if (ip->version != 4 || ip->ihl != 5)
        return XDP_PASS;

    struct udphdr *udp = (void *)(ip + 1);
    int is_v2 = 0;
    struct v2_msg *msg = (void *)0;
    if (ip->protocol == IPPROTO_UDP && (void *)(udp + 1) <= data_end &&
        udp->dest == bpf_htons(V2_PORT) &&
        bpf_ntohs(udp->len) == sizeof(*udp) + sizeof(struct v2_msg)) {
        msg = (void *)(udp + 1);
        if ((void *)(msg + 1) <= data_end &&
            msg->magic == bpf_htonl(V2_MAGIC) &&
            msg->version == V2_VERSION) {
            is_v2 = 1;
        }
    }

    if (!is_v2) {
        /* Track real passing L3/L4 traffic in per-flow temporal map */
        v2_track_live_flow(ctx, ip);
        return XDP_PASS;
    }

    if (msg->opcode & V2_OP_RESP_BIT)
        return XDP_PASS;

    __u32 model_id = (__u32)(msg->model_id & (V2_MAX_MODELS - 1));
    struct v2_model_ctrl *ctrl = bpf_map_lookup_elem(&v2_ctrl_map, &model_id);
    if (!ctrl) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    v2_inc_stat(V2_STAT_RX_VALID);
    __u32 seq = bpf_ntohl(msg->seq);
    __u8  op  = msg->opcode;

    /* Fast-path control opcodes handled directly in entry stage */
    if (op == V2_OP_PING) {
        __u64 now = bpf_ktime_get_ns();
        msg->ack    = msg->seq;
        msg->opcode = op | V2_OP_RESP_BIT;
        write_be64(&msg->body[0], now);
        msg->body[8] = (__u8)(ctrl->active_slot & 1U);
        msg->body[9] = V2_MAX_MODELS;
        v2_swap_and_csum(ctx, eth, ip, udp, msg);
        v2_inc_stat(V2_STAT_TX_OK);
        return XDP_TX;
    }

    if (op == V2_OP_STATS) {
        msg->ack    = msg->seq;
        msg->opcode = op | V2_OP_RESP_BIT;
        write_be64(&msg->body[0],  v2_read_cpu_stat(V2_STAT_RX_VALID));
        write_be64(&msg->body[8],  v2_read_cpu_stat(V2_STAT_TX_OK));
        write_be64(&msg->body[16], v2_read_cpu_stat(V2_STAT_POLICY_DROP));
        write_be64(&msg->body[24], v2_read_cpu_stat(V2_STAT_TAIL_CALLS));
        write_be64(&msg->body[32], v2_read_cpu_stat(V2_STAT_WEIGHT_UPDATE));
        write_be64(&msg->body[40], v2_read_cpu_stat(V2_STAT_FLOW_PACKETS));
        write_be64(&msg->body[48], v2_read_cpu_stat(V2_STAT_RING_EMIT));
        v2_swap_and_csum(ctx, eth, ip, udp, msg);
        v2_inc_stat(V2_STAT_TX_OK);
        return XDP_TX;
    }

    if (op == V2_OP_WEIGHT_DELTA) {
        __u32 token   = read_be32(&msg->body[0]);
        __u32 upd_seq = read_be32(&msg->body[4]);
        __u8  neuron  = msg->body[8] & (V2_OUT_DIM - 1);
        __s8  zero_out[V2_OUT_DIM] = {};

        if (ctrl->auth_token == 0 || token != ctrl->auth_token || upd_seq <= ctrl->update_seq) {
            v2_inc_stat(V2_STAT_AUTH_FAIL);
            v2_emit_event(ip->saddr, udp->source, seq, V2_ACT_AUTH_FAIL, op,
                          (__u8)model_id, (__u8)ctrl->active_slot, neuron, 0, zero_out);
            return XDP_DROP;
        }

        __u32 cur_slot  = ctrl->active_slot & 1U;
        __u32 next_slot = cur_slot ^ 1U;
        __u32 cur_idx   = model_id * 2U + cur_slot;
        __u32 next_idx  = model_id * 2U + next_slot;

        struct v2_model *cur_m  = bpf_map_lookup_elem(&v2_model_map, &cur_idx);
        struct v2_model *next_m = bpf_map_lookup_elem(&v2_model_map, &next_idx);
        if (!cur_m || !next_m) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }

        /* Copy active model to inactive slot via bpf_loop, apply signed delta, flip slot atomically */
        struct model_copy_ctx cctx = {
            .src = (const __u64 *)cur_m,
            .dst = (__u64 *)next_m,
        };
        bpf_loop(sizeof(struct v2_model) / 8, v2_copy_model_cb, &cctx, 0);

        __s32 db3 = (__s32)read_be32(&msg->body[25]);
#pragma unroll
        for (int j = 0; j < V2_H2_DIM; j++) {
            __s32 nw = (__s32)next_m->w3[neuron][j] + (__s32)((__s8)msg->body[9 + j]);
            if (nw < -127)
                nw = -127;
            else if (nw > 127)
                nw = 127;
            next_m->w3[neuron][j] = (__s8)nw;
        }
        next_m->b3[neuron] += db3;

        ctrl->active_slot = next_slot;
        ctrl->update_seq  = upd_seq;
        v2_inc_stat(V2_STAT_WEIGHT_UPDATE);

        zero_out[0] = (__s8)next_slot;
        v2_emit_event(ip->saddr, udp->source, seq, V2_ACT_WEIGHT_UPDATE, op,
                      (__u8)model_id, (__u8)next_slot, neuron, 255, zero_out);

        msg->ack     = msg->seq;
        msg->opcode  = op | V2_OP_RESP_BIT;
        msg->body[0] = (__u8)next_slot;
        msg->body[1] = neuron;
        v2_swap_and_csum(ctx, eth, ip, udp, msg);
        v2_inc_stat(V2_STAT_TX_OK);
        return XDP_TX;
    }

    /* Inference opcodes: stage input(s) into per-CPU scratchpad and tail-call Layer 1 */
    if (op != V2_OP_INFER && op != V2_OP_BATCH_INFER &&
        op != V2_OP_POLICY_ENFORCE && op != V2_OP_FLOW_INFER) {
        return XDP_PASS;
    }

    __u32 zero = 0;
    struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero);
    if (!sc) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    __u8 blen = 1;
    if (op == V2_OP_BATCH_INFER) {
        blen = msg->batch_len;
        if (blen < 1)
            blen = 1;
        else if (blen > V2_MAX_BATCH)
            blen = V2_MAX_BATCH;
    }

    sc->seq             = seq;
    sc->src_ip          = ip->saddr;
    sc->src_port        = udp->source;
    sc->ingress_ifindex = BPF_CORE_READ(ctx, ingress_ifindex);
    sc->opcode          = op;
    sc->model_id        = (__u8)model_id;
    sc->active_slot     = (__u8)(ctrl->active_slot & 1U);
    sc->batch_len       = blen;
    sc->batch_idx       = 0;

    if (op == V2_OP_FLOW_INFER) {
        __u32 target_ip = *(__u32 *)&msg->body[0];
        if (target_ip == 0)
            target_ip = ip->saddr;
        struct v2_flow_state *fs = bpf_map_lookup_elem(&v2_flow_map, &target_ip);
        if (fs) {
            v2_flow_to_features(fs, sc->inputs[0]);
            sc->flow_pkts         = fs->pkt_count;
            sc->flow_bytes        = fs->byte_count;
            sc->flow_ewma_iat_us  = fs->ewma_iat_us;
            sc->flow_ewma_len     = fs->ewma_len;
            sc->flow_port_changes = fs->port_changes;
        } else {
#pragma unroll
            for (int i = 0; i < V2_IN_DIM; i++) {
                sc->inputs[0][i] = 0;
            }
            sc->flow_pkts         = 0;
            sc->flow_bytes        = 0;
            sc->flow_ewma_iat_us  = 0;
            sc->flow_ewma_len     = 0;
            sc->flow_port_changes = 0;
        }
    } else {
        /* Copy up to 4 x 64-byte feature vectors from packet body into scratchpad */
        for (int b = 0; b < V2_MAX_BATCH; b++) {
            if ((__u8)b >= blen)
                break;
            for (int i = 0; i < V2_IN_DIM; i++) {
                sc->inputs[b][i] = (__s8)msg->body[b * V2_IN_DIM + i];
            }
        }
    }

    v2_inc_stat(V2_STAT_TAIL_CALLS);
    bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
    v2_inc_stat(V2_STAT_ERR);
    return XDP_PASS;
}

/* ==================== STAGE 1: Layer 1 (64 -> 32) via bpf_loop ==================== */
struct l1_cb_ctx {
    const struct v2_model *m;
    const struct v2_luts  *luts;
    struct v2_scratch     *sc;
    __u32                  bidx;
};

static long v2_l1_neuron_cb(__u64 h, void *ctx) {
    struct l1_cb_ctx *c = ctx;
    if (h >= V2_H1_DIM)
        return 1;
    __u32 b = c->bidx & (V2_MAX_BATCH - 1);
    c->sc->h1[h] = v2_eval_l1_neuron(c->m, c->luts, c->sc->inputs[b], (__u32)h);
    return 0;
}

SEC("xdp")
int xdp_v2_layer1(struct xdp_md *ctx) {
    __u32 zero = 0;
    struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero);
    struct v2_luts *luts  = bpf_map_lookup_elem(&v2_lut_map, &zero);
    if (!sc || !luts) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    __u32 midx = ((__u32)(sc->model_id & (V2_MAX_MODELS - 1))) * 2U + ((__u32)(sc->active_slot & 1U));
    struct v2_model *m = bpf_map_lookup_elem(&v2_model_map, &midx);
    if (!m) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    struct l1_cb_ctx lctx = {
        .m    = m,
        .luts = luts,
        .sc   = sc,
        .bidx = sc->batch_idx,
    };
    bpf_loop(V2_H1_DIM, v2_l1_neuron_cb, &lctx, 0);

    v2_inc_stat(V2_STAT_TAIL_CALLS);
    bpf_tail_call(ctx, &v2_progs, V2_STAGE_L2);
    v2_inc_stat(V2_STAT_ERR);
    return XDP_PASS;
}

/* ==================== STAGE 2: Layer 2 (32 -> 16 + Residual Skip) via bpf_loop ==================== */
struct l2_cb_ctx {
    const struct v2_model *m;
    const struct v2_luts  *luts;
    struct v2_scratch     *sc;
};

static long v2_l2_neuron_cb(__u64 j, void *ctx) {
    struct l2_cb_ctx *c = ctx;
    if (j >= V2_H2_DIM)
        return 1;
    c->sc->h2[j] = v2_eval_l2_neuron(c->m, c->luts, c->sc->h1, (__u32)j);
    return 0;
}

SEC("xdp")
int xdp_v2_layer2(struct xdp_md *ctx) {
    __u32 zero = 0;
    struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero);
    struct v2_luts *luts  = bpf_map_lookup_elem(&v2_lut_map, &zero);
    if (!sc || !luts) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    __u32 midx = ((__u32)(sc->model_id & (V2_MAX_MODELS - 1))) * 2U + ((__u32)(sc->active_slot & 1U));
    struct v2_model *m = bpf_map_lookup_elem(&v2_model_map, &midx);
    if (!m) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    struct l2_cb_ctx lctx = {
        .m    = m,
        .luts = luts,
        .sc   = sc,
    };
    bpf_loop(V2_H2_DIM, v2_l2_neuron_cb, &lctx, 0);

    v2_inc_stat(V2_STAT_TAIL_CALLS);
    bpf_tail_call(ctx, &v2_progs, V2_STAGE_L3);
    v2_inc_stat(V2_STAT_ERR);
    return XDP_PASS;
}

/* ==================== STAGE 3: Layer 3 (16 -> 8 + Softmax) + Policy/Reply ==================== */
SEC("xdp")
int xdp_v2_layer3(struct xdp_md *ctx) {
    __u32 zero = 0;
    struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero);
    struct v2_luts *luts  = bpf_map_lookup_elem(&v2_lut_map, &zero);
    if (!sc || !luts) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    __u32 model_id = (__u32)(sc->model_id & (V2_MAX_MODELS - 1));
    __u32 midx     = model_id * 2U + ((__u32)(sc->active_slot & 1U));
    struct v2_model *m = bpf_map_lookup_elem(&v2_model_map, &midx);
    struct v2_model_ctrl *ctrl = bpf_map_lookup_elem(&v2_ctrl_map, &model_id);
    if (!m || !ctrl) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    __u32 b = (__u32)(sc->batch_idx & (V2_MAX_BATCH - 1));
    __s8 out[V2_OUT_DIM];
    __u8 pred = 0;
    __u8 conf = 0;
    v2_eval_l3_and_softmax(m, luts, sc->h2, out, &pred, &conf);

#pragma unroll
    for (int o = 0; o < V2_OUT_DIM; o++) {
        sc->batch_outs[b][o] = out[o];
    }
    sc->batch_preds[b] = pred;
    sc->batch_confs[b] = conf;

    /* Loop back to Stage 1 for remaining vectors in a batched packet */
    if (sc->batch_idx + 1 < sc->batch_len && sc->batch_idx + 1 < V2_MAX_BATCH) {
        sc->batch_idx++;
        v2_inc_stat(V2_STAT_TAIL_CALLS);
        bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    /* ML-driven XDP verdict enforcement */
    if (sc->opcode == V2_OP_POLICY_ENFORCE && (ctrl->policy_mask & (1U << pred))) {
        v2_inc_stat(V2_STAT_POLICY_DROP);
        v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_POLICY_DROP,
                      sc->opcode, sc->model_id, sc->active_slot, pred, conf, out);
        return XDP_DROP;
    }

    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct v2_msg *msg;
    if (v2_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    __u8 act = (sc->opcode == V2_OP_FLOW_INFER) ? V2_ACT_FLOW_INFER : V2_ACT_INFER;
    v2_emit_event(sc->src_ip, sc->src_port, sc->seq, act,
                  sc->opcode, sc->model_id, sc->active_slot, pred, conf, out);

    msg->ack       = msg->seq;
    msg->opcode    = sc->opcode | V2_OP_RESP_BIT;
    msg->model_id  = sc->model_id;
    msg->batch_len = sc->batch_len;

    /* Pack up to 4 x 16-byte result slots into body[0..63] */
    for (int i = 0; i < V2_MAX_BATCH; i++) {
        if ((__u8)i >= sc->batch_len)
            break;
        __u32 off = (__u32)i * 16U;
#pragma unroll
        for (int o = 0; o < V2_OUT_DIM; o++) {
            msg->body[off + o] = (__u8)sc->batch_outs[i][o];
        }
        msg->body[off + 8]  = sc->batch_preds[i];
        msg->body[off + 9]  = sc->batch_confs[i];
        msg->body[off + 10] = sc->active_slot;
        msg->body[off + 11] = sc->model_id;
        msg->body[off + 12] = 0;
        msg->body[off + 13] = 0;
        msg->body[off + 14] = 0;
        msg->body[off + 15] = 0;
    }

    if (sc->opcode == V2_OP_FLOW_INFER) {
        write_be64(&msg->body[16], sc->flow_pkts);
        write_be64(&msg->body[24], sc->flow_bytes);
        msg->body[32] = (__u8)(sc->flow_ewma_iat_us >> 24);
        msg->body[33] = (__u8)(sc->flow_ewma_iat_us >> 16);
        msg->body[34] = (__u8)(sc->flow_ewma_iat_us >> 8);
        msg->body[35] = (__u8)(sc->flow_ewma_iat_us);
        msg->body[36] = (__u8)(sc->flow_ewma_len >> 24);
        msg->body[37] = (__u8)(sc->flow_ewma_len >> 16);
        msg->body[38] = (__u8)(sc->flow_ewma_len >> 8);
        msg->body[39] = (__u8)(sc->flow_ewma_len);
        msg->body[40] = (__u8)(sc->flow_port_changes >> 24);
        msg->body[41] = (__u8)(sc->flow_port_changes >> 16);
        msg->body[42] = (__u8)(sc->flow_port_changes >> 8);
        msg->body[43] = (__u8)(sc->flow_port_changes);
    }

    v2_swap_and_csum(ctx, eth, ip, udp, msg);
    v2_inc_stat(V2_STAT_TX_OK);
    return XDP_TX;
}

char _license[] SEC("license") = "Dual BSD/GPL";
