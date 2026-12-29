//go:build ignore
/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */

#include "bpf_compat.h"
#include "v2_core.h"

/* Tail-call program array indices */
#define V2_STAGE_L1  0
#define V2_STAGE_L2  1
#define V2_STAGE_L3  2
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
    V2_STAT_INLINE_ALLOW  = 10,
    V2_STAT_INLINE_DROP   = 11,
    V2_STAT_POLICY_SET    = 12,
    V2_STAT_FLOW_RESET    = 13,
    V2_STAT_SWARM_DISP    = 14,
    V2_STAT_SWARM_REJ     = 15,
    V2_STAT_PLUGIN_CALL   = 16,
    V2_STAT_PLUGIN_MISS   = 17,
    V2_STAT_XDP_FWD       = 18,
    V2_STAT_FIB_HIT         = 19,
    V2_STAT_FIB_FALLBACK    = 20,
    V2_STAT_RING_DROP_SWARM = 21,
    V2_STAT_RING_DROP_FWD   = 22,
    V2_STAT_FLOW_ERR        = 23,
    V2_STAT_ALLOWLIST_PASS  = 24,
    V2_STAT_MAX             = 25,
};

/* struct v2_plugin_cfg and struct v2_model_ctrl are shared via v2_core.h */

/* Periodic flow counter half-life decay and cached inline DROP verdict TTL (60s). */
#define V2_FLOW_DECAY_NS  (60ULL * 1000000000ULL)
#define V2_VERDICT_TTL_NS (60ULL * 1000000000ULL)

/* Per-flow temporal state + cached autonomous ML verdict. */
struct v2_flow_state {
    __u64 pkt_count;
    __u64 byte_count;
    __u64 last_ts_ns;
    __u64 last_decay_ns;
    __u64 verdict_ts_ns;
    __u32 ewma_iat_us;
    __u32 ewma_len;
    __u32 tcp_count;
    __u32 udp_count;
    __u32 icmp_count;
    __u32 syn_count;       /* TCP SYN-only (SYN=1, ACK=0) */
    __u32 rst_count;       /* TCP RST */
    __u32 fin_count;       /* TCP FIN */
    __u32 psh_count;       /* TCP PSH */
    __u32 small_pkt_count; /* packets with pkt_len <= 80 */
    __u32 window_pkts;     /* decayed packet denominator matching small_pkt_count */
    __u32 ewma_log_iat;    /* Q4 fixed-point EWMA of ilog2(delta_us) over [0..32s] */
    __u32 ewma_iat_dev;    /* Q4 fixed-point EWMA of |log_iat - ewma_log_iat| (bimodality) */
    __u32 unique_port_xor;
    __u16 last_dport;
    __u16 port_changes;
    __u8  hist_idx;
    __u8  verdict;
    __u8  last_pred;
    __u8  last_conf;
    __s8  recent_lens[16]; /* scaled packet lengths [-120..120] */
    __s8  recent_iats[16]; /* scaled IATs [-120..120] */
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
    __u8  is_ipv6;
    __u64 flow_pkts;
    __u64 flow_bytes;
    __u32 flow_ewma_iat_us;
    __u32 flow_ewma_len;
    __u32 flow_port_changes;
    __u32 task_seq;
    __u16 reply_port;
    __u16 operand_len;
    __u8  subop;
    __u8  swarm_flags;
    __u16 swarm_pad;
    struct v2_flow_key flow_key;
};

/* Binary machine-speed swarm dispatch event streamed from XDP to the local node actuator (216 B). */
struct v2_swarm_event {
    __u64 ts_ns;
    __u32 src_ip;
    __u32 seq;
    __u32 task_seq;
    __u16 src_port;
    __u16 reply_port;
    __u8  model_id;
    __u8  active_slot;
    __u8  pred_class;
    __u8  confidence;
    __u16 operand_len;
    __u8  subop;
    __u8  flags;
    __s8  logits[V2_OUT_DIM];
    __u8  operand[V2_SWARM_OPERAND_MAX];
};

_Static_assert(sizeof(struct v2_swarm_event) == 216, "v2_swarm_event must be 216 bytes");

/* Zero-drop cold-neighbor fallback event carrying a complete 272B v2_msg to swarm-node UDP sender. */
struct v2_fwd_fallback {
    __u32 dst_ip;       /* IPv4 in network byte order (when is_ipv6 == 0) */
    __u16 dst_port;     /* UDP port in network byte order */
    __u8  hop;          /* 1 = Hop-1 forward to peer, 2 = Hop-2 signed reply to coordinator */
    __u8  fib_rc;       /* bpf_fib_lookup() return code (e.g. BPF_FIB_LKUP_RET_NO_NEIGH = 7) */
    __u8  is_ipv6;      /* 0 = IPv4, 1 = IPv6 */
    __u8  pad[3];
    __u8  dst_ip6[16];  /* IPv6 in network byte order (when is_ipv6 == 1) */
    __u8  frame[V2_FRAME_SIZE];
};

_Static_assert(sizeof(struct v2_fwd_fallback) == V2_FWD_FALLBACK_SIZE, "v2_fwd_fallback must be 300 bytes");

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
    __uint(max_entries, V2_MAX_MODELS);
    __type(key, __u32);
    __type(value, struct v2_runtime_state);
} v2_runtime_map SEC(".maps");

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

/* Dynamic hot-pluggable kernel module slots (0..7), updated live without detaching XDP. */
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, V2_MAX_PLUGINS);
    __type(key, __u32);
    __type(value, __u32);
} v2_plugins SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, V2_MAX_PLUGINS);
    __type(key, __u32);
    __type(value, struct v2_plugin_cfg);
} v2_plugin_cfg_map SEC(".maps");

/* Peer L2/L3 routing table for zero-copy XDP-to-XDP neural tensor forwarding (OP_SWARM_FORWARD). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, V2_MAX_PEERS);
    __type(key, __u32);
    __type(value, struct v2_peer_route);
} v2_peer_map SEC(".maps");

struct v2_lpm4_key {
    __u32 prefixlen;
    __u8  data[4];
};

struct v2_lpm6_key {
    __u32 prefixlen;
    __u8  data[16];
};

/* IPv4 CIDR allowlist bypassing autonomous inline ML drops (BPF_MAP_TYPE_LPM_TRIE). */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct v2_lpm4_key);
    __type(value, __u8);
} v2_allow4_map SEC(".maps");

/* IPv6 CIDR allowlist bypassing autonomous inline ML drops (BPF_MAP_TYPE_LPM_TRIE). */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct v2_lpm6_key);
    __type(value, __u8);
} v2_allow6_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct v2_flow_key);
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

/* Dedicated 512 KiB lock-free ring buffer delivering binary swarm actions + operands to node actuator. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} v2_swarm_rb SEC(".maps");

/* Dedicated 256 KiB ring buffer staging complete 272B frames on cold-ARP BPF_FIB_LKUP_RET_NO_NEIGH. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} v2_fwd_rb SEC(".maps");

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

/* Rate-limited V2_ACT_AUTH_FAIL telemetry (max 1 event per 10ms per model). */
static __always_inline void v2_emit_auth_fail(__u32 model_id, __u32 src_ip, __u16 src_port,
                                              __u32 seq, __u8 opcode, __u8 slot,
                                              __u8 pred, const __s8 out[V2_OUT_DIM]) {
    __u32 mid = model_id & (V2_MAX_MODELS - 1);
    struct v2_runtime_state *rt = bpf_map_lookup_elem(&v2_runtime_map, &mid);
    if (rt) {
        __u64 now = bpf_ktime_get_ns();
        int allow = 0;
        bpf_spin_lock(&rt->lock);
        if (now >= rt->last_auth_fail_ns + 10000000ULL || rt->last_auth_fail_ns == 0) {
            rt->last_auth_fail_ns = now;
            allow = 1;
        }
        bpf_spin_unlock(&rt->lock);
        if (!allow)
            return;
    }
    v2_emit_event(src_ip, src_port, seq, V2_ACT_AUTH_FAIL, opcode,
                  (__u8)mid, slot, pred, 0, out);
}

static __always_inline __u8 v2_effective_conf_thresh(__u32 model_id, __u8 base_th) {
    __u32 mid = model_id & (V2_MAX_MODELS - 1);
    struct v2_runtime_state *rt = bpf_map_lookup_elem(&v2_runtime_map, &mid);
    if (!rt)
        return base_th;
    __u8 dyn = rt->dyn_conf_thresh;
    return dyn > base_th ? dyn : base_th;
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

static __always_inline __u64 read_be64(const __u8 *src) {
    return ((__u64)read_be32(src) << 32) | (__u64)read_be32(src + 4);
}

/* bpf_loop callback hashing 8-byte blocks for SipHash-2-4 in XDP. */
struct sip_loop_ctx {
    struct v2_sip_state st;
    const __u8         *base;
    const void         *data_end;
    __u32               max_blocks;
};

static long v2_sip_block_cb(__u64 idx, void *ctx) {
    struct sip_loop_ctx *c = ctx;
    if (idx >= (__u64)c->max_blocks || idx >= 31ULL)
        return 1;
    const __u8 *p = c->base + (idx * 8ULL);
    if ((const void *)(p + 8) > c->data_end)
        return 1;
    v2_sip_compress(&c->st, v2_load_le64(p));
    return 0;
}

/* Sign full XDP_TX reply (V2_DOMAIN_REPLY || hdr || ack+magic || body[0..23] || body[32..255]) into body[24..31]. */
static __always_inline void v2_sign_reply(struct xdp_md *ctx,
                                          const struct v2_model_ctrl *ctrl,
                                          struct v2_msg *msg) {
    if (!ctrl || (ctrl->auth_k0 == 0 && ctrl->auth_k1 == 0)) {
        write_be64(&msg->body[24], 0ULL);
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

    struct sip_loop_ctx lctx = {
        .base       = &msg->body[32],
        .data_end   = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .max_blocks = 28,
    };
    v2_sip_init_domain(&lctx.st, ctrl->auth_k0, ctrl->auth_k1, V2_DOMAIN_REPLY);
    v2_sip_compress(&lctx.st, v2_load_le64(hdr_blk));
    v2_sip_compress(&lctx.st, v2_load_le64(ack_blk));
    v2_sip_compress(&lctx.st, v2_load_le64(&msg->body[0]));
    v2_sip_compress(&lctx.st, v2_load_le64(&msg->body[8]));
    v2_sip_compress(&lctx.st, v2_load_le64(&msg->body[16]));
    (void)bpf_loop(28, v2_sip_block_cb, &lctx, 0);

    __u64 mac = v2_sip_finish(&lctx.st, 272ULL);
    write_be64(&msg->body[24], mac);
}

/* Compute Hop-1 -> Hop-2 forwarding MAC using explicit key (k0, k1).
 * IPv4 (body[83]==0x55): V2_DOMAIN_FWD || hdr || body[0..79] || body[80..83] || 0..0 (104B).
 * IPv6 (body[83]==0x56): appends body[92..107] (16B IPv6 coordinator address) (120B). */
static __always_inline __u64 v2_compute_fwd_mac_key(struct xdp_md *ctx,
                                                    __u64 k0, __u64 k1,
                                                    const struct v2_msg *msg) {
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

    __u8 tail_blk[8] = {
        msg->body[80], msg->body[81], msg->body[82], msg->body[83],
        0, 0, 0, 0,
    };

    struct sip_loop_ctx lctx = {
        .base       = &msg->body[0],
        .data_end   = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .max_blocks = 10,
    };
    v2_sip_init_domain(&lctx.st, k0, k1, V2_DOMAIN_FWD);
    v2_sip_compress(&lctx.st, v2_load_le64(hdr_blk));
    (void)bpf_loop(10, v2_sip_block_cb, &lctx, 0);
    v2_sip_compress(&lctx.st, v2_load_le64(tail_blk));
    if (msg->body[83] == V2_FWD_COORD_MARKER_V6) {
        v2_sip_compress(&lctx.st, v2_load_le64(&msg->body[92]));
        v2_sip_compress(&lctx.st, v2_load_le64(&msg->body[100]));
        return v2_sip_finish(&lctx.st, 120ULL);
    }
    return v2_sip_finish(&lctx.st, 104ULL);
}

static __always_inline __u64 v2_compute_fwd_mac(struct xdp_md *ctx,
                                                const struct v2_model_ctrl *ctrl,
                                                const struct v2_msg *msg) {
    return v2_compute_fwd_mac_key(ctx, ctrl->auth_k0, ctrl->auth_k1, msg);
}

static __always_inline int v2_verify_fwd_mac(struct xdp_md *ctx,
                                             const struct v2_model_ctrl *ctrl,
                                             const struct v2_msg *msg) {
    if (ctrl->auth_k0 == 0 && ctrl->auth_k1 == 0)
        return 0;
    __u64 got = read_be64(&msg->body[V2_FWD_AUTH_OFF]);
    __u64 want = v2_compute_fwd_mac_key(ctx, ctrl->auth_k0, ctrl->auth_k1, msg);
    if ((want ^ got) == 0ULL)
        return 1;
    if (ctrl->prev_auth_k0 != 0 || ctrl->prev_auth_k1 != 0) {
        __u64 want_prev = v2_compute_fwd_mac_key(ctx, ctrl->prev_auth_k0, ctrl->prev_auth_k1, msg);
        if ((want_prev ^ got) == 0ULL)
            return 1;
    }
    return 0;
}

static __always_inline __u64 v2_compute_control_mac_key(struct xdp_md *ctx,
                                                        __u64 k0, __u64 k1,
                                                        const struct v2_msg *msg) {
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

    struct sip_loop_ctx lctx = {
        .base       = &msg->body[8],
        .data_end   = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .max_blocks = 31,
    };
    v2_sip_init_domain(&lctx.st, k0, k1, V2_DOMAIN_CTRL);
    v2_sip_compress(&lctx.st, v2_load_le64(hdr_blk));
    (void)bpf_loop(31, v2_sip_block_cb, &lctx, 0);
    return v2_sip_finish(&lctx.st, 264ULL);
}

/* Verify domain-separated full-frame SipHash-2-4 MAC (active or previous grace key) + replay window. */
static __always_inline int v2_verify_control_mac(struct xdp_md *ctx,
                                                 __u32 model_id,
                                                 const struct v2_model_ctrl *ctrl,
                                                 const struct v2_msg *msg,
                                                 __u32 *upd_seq_out) {
    if (ctrl->auth_k0 == 0 && ctrl->auth_k1 == 0)
        return 0;

    __u32 upd_seq = read_be32(&msg->body[8]);
    if (upd_seq == 0)
        return 0;

    __u64 provided = read_be64(&msg->body[0]);
    __u64 expected = v2_compute_control_mac_key(ctx, ctrl->auth_k0, ctrl->auth_k1, msg);
    if ((expected ^ provided) != 0ULL) {
        if (ctrl->prev_auth_k0 == 0 && ctrl->prev_auth_k1 == 0)
            return 0;
        __u64 prev_exp = v2_compute_control_mac_key(ctx, ctrl->prev_auth_k0, ctrl->prev_auth_k1, msg);
        if ((prev_exp ^ provided) != 0ULL)
            return 0;
    }

    __u32 mid = model_id & (V2_MAX_MODELS - 1);
    struct v2_runtime_state *rt = bpf_map_lookup_elem(&v2_runtime_map, &mid);
    if (!rt)
        return 0;

    bpf_spin_lock(&rt->lock);
    int ok = v2_replay_accept(upd_seq, &rt->last_seq, &rt->replay_mask);
    bpf_spin_unlock(&rt->lock);
    if (!ok)
        return 0;

    *upd_seq_out = upd_seq;
    return 1;
}

static __always_inline int v2_parse_packet(struct xdp_md *ctx,
                                           struct ethhdr **eth_out,
                                           struct iphdr **ip_out,
                                           struct udphdr **udp_out,
                                           struct v2_msg **msg_out) {
    void *data     = (void *)(long)BPF_CORE_READ(ctx, data);
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);

    struct ethhdr *eth;
    void *l3;
    __be16 proto;
    if (syn_parse_eth_l3(data, data_end, &eth, &l3, &proto) < 0)
        return -1;
    if (proto != bpf_htons(ETH_P_IP))
        return -1;

    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end)
        return -1;
    if (ip->version != 4 || ip->ihl != 5 || ip->protocol != IPPROTO_UDP)
        return -1;
    /* Reject IPv4 fragments (IP_MF | IP_OFFSET) */
    if ((ip->frag_off & bpf_htons(0x3FFF)) != 0)
        return -1;
    if (syn_is_invalid_unicast_ipv4(ip->saddr) || syn_is_invalid_unicast_ipv4(ip->daddr))
        return -1;

    struct udphdr *udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > data_end)
        return -1;
    if (udp->dest != bpf_htons(V2_PORT))
        return -1;
    __u16 ulen = bpf_ntohs(udp->len);
    if (ulen != sizeof(*udp) + sizeof(struct v2_msg))
        return -1;
    if (bpf_ntohs(ip->tot_len) != sizeof(*ip) + ulen)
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

static __always_inline __u32 v2_ipv6_flow_key(const struct in6_addr *addr) {
    __u32 k = addr->in6_u.u6_addr32[0] ^
              addr->in6_u.u6_addr32[1] ^
              addr->in6_u.u6_addr32[2] ^
              addr->in6_u.u6_addr32[3];
    return k ? k : 1U;
}

static __always_inline int v2_parse_packet_v6(struct xdp_md *ctx,
                                              struct ethhdr **eth_out,
                                              struct ipv6hdr **ip6_out,
                                              struct udphdr **udp_out,
                                              struct v2_msg **msg_out) {
    void *data     = (void *)(long)BPF_CORE_READ(ctx, data);
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);

    struct ethhdr *eth;
    void *l3;
    __be16 proto;
    if (syn_parse_eth_l3(data, data_end, &eth, &l3, &proto) < 0)
        return -1;
    if (proto != bpf_htons(ETH_P_IPV6))
        return -1;

    struct ipv6hdr *ip6 = l3;
    if ((void *)(ip6 + 1) > data_end)
        return -1;
    if (ip6->version != 6 || ip6->nexthdr != IPPROTO_UDP)
        return -1;

    struct udphdr *udp = (void *)(ip6 + 1);
    if ((void *)(udp + 1) > data_end)
        return -1;
    if (udp->dest != bpf_htons(V2_PORT))
        return -1;
    __u16 ulen = bpf_ntohs(udp->len);
    if (ulen != sizeof(*udp) + sizeof(struct v2_msg))
        return -1;
    if (bpf_ntohs(ip6->payload_len) != ulen)
        return -1;

    struct v2_msg *msg = (void *)(udp + 1);
    if ((void *)(msg + 1) > data_end)
        return -1;
    if (msg->magic != bpf_htonl(V2_MAGIC) || msg->version != V2_VERSION)
        return -1;

    *eth_out = eth;
    *ip6_out = ip6;
    *udp_out = udp;
    *msg_out = msg;
    return 0;
}

static __always_inline void v2_recompute_v6_udp_csum(struct xdp_md *ctx,
                                                     struct ipv6hdr *ip6,
                                                     struct udphdr *udp,
                                                     const struct v2_msg *msg) {
    ip6->hop_limit = 64;
    udp->check     = 0;

    __u32 sum = 0;
#pragma unroll
    for (int i = 0; i < 8; i++) {
        sum += (__u32)ip6->saddr.in6_u.u6_addr16[i];
        sum += (__u32)ip6->daddr.in6_u.u6_addr16[i];
    }
    sum += bpf_htons(IPPROTO_UDP);
    sum += udp->len;
    sum += udp->source;
    sum += udp->dest;
    sum += udp->len;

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

static __always_inline void v2_swap_and_csum_v6(struct xdp_md *ctx,
                                                struct ethhdr *eth,
                                                struct ipv6hdr *ip6,
                                                struct udphdr *udp,
                                                struct v2_msg *msg) {
    __u8 tmp_mac[ETH_ALEN];
#pragma unroll
    for (int i = 0; i < ETH_ALEN; i++) {
        tmp_mac[i] = eth->h_dest[i];
        eth->h_dest[i] = eth->h_source[i];
        eth->h_source[i] = tmp_mac[i];
    }

#pragma unroll
    for (int i = 0; i < 4; i++) {
        __be32 t = ip6->saddr.in6_u.u6_addr32[i];
        ip6->saddr.in6_u.u6_addr32[i] = ip6->daddr.in6_u.u6_addr32[i];
        ip6->daddr.in6_u.u6_addr32[i] = t;
    }

    __be16 tmp_port = udp->source;
    udp->source     = udp->dest;
    udp->dest       = tmp_port;
    v2_recompute_v6_udp_csum(ctx, ip6, udp, msg);
}

static __always_inline void v2_make_flow_key4(__be32 ip4, struct v2_flow_key *out) {
    __builtin_memset(out, 0, sizeof(*out));
    out->family = AF_INET;
    __builtin_memcpy(out->addr, &ip4, 4);
}

static __always_inline void v2_make_flow_key6(const __u8 ip6[16], struct v2_flow_key *out) {
    __builtin_memset(out, 0, sizeof(*out));
    out->family = AF_INET6;
    __builtin_memcpy(out->addr, ip6, 16);
}

static __always_inline int v2_is_allowlisted_v4(__be32 ip4) {
    struct v2_lpm4_key k = {};
    k.prefixlen = 32;
    __builtin_memcpy(k.data, &ip4, 4);
    __u8 *v = bpf_map_lookup_elem(&v2_allow4_map, &k);
    return (v && *v != 0) ? 1 : 0;
}

static __always_inline int v2_is_allowlisted_v6(const struct in6_addr *ip6) {
    struct v2_lpm6_key k = {};
    k.prefixlen = 128;
    __builtin_memcpy(k.data, ip6->in6_u.u6_addr8, 16);
    __u8 *v = bpf_map_lookup_elem(&v2_allow6_map, &k);
    return (v && *v != 0) ? 1 : 0;
}

/* Integer floor(log2(v)) for v > 0 (0 -> 0); 5 branch steps, verifier-safe. */
static __always_inline __u32 v2_ilog2_u32(__u32 v) {
    __u32 r = 0;
    if (v >= (1U << 16)) { v >>= 16; r += 16; }
    if (v >= (1U << 8))  { v >>= 8;  r += 8;  }
    if (v >= (1U << 4))  { v >>= 4;  r += 4;  }
    if (v >= (1U << 2))  { v >>= 2;  r += 2;  }
    if (v >= (1U << 1))  { r += 1; }
    return r;
}

static __always_inline struct v2_flow_state *v2_track_live_flow_v6(struct xdp_md *ctx,
                                                                   const struct ipv6hdr *ip6,
                                                                   const struct v2_flow_key *fkey) {
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);
    __u64 now      = bpf_ktime_get_ns();
    __u32 pkt_len  = 40U + (__u32)bpf_ntohs(ip6->payload_len);
    __u64 max_len  = (__u64)((const __u8 *)data_end - (const __u8 *)ip6);
    if (pkt_len > max_len)
        pkt_len = (__u32)max_len;
    __u16 dport = 0;
    __u8 tcp_flags = 0;
    const __u8 *l4 = (const __u8 *)(ip6 + 1);
    if (ip6->nexthdr == IPPROTO_UDP) {
        const struct udphdr *u = (const void *)l4;
        if ((const void *)(u + 1) <= data_end)
            dport = bpf_ntohs(u->dest);
    } else if (ip6->nexthdr == IPPROTO_TCP) {
        const struct tcphdr *t = (const void *)l4;
        if ((const void *)(t + 1) <= data_end) {
            dport = bpf_ntohs(t->dest);
            tcp_flags = ((const __u8 *)t)[13];
        }
    }

    __s32 len_feat = (__s32)(pkt_len >> 3) - 60;
    if (len_feat < -120)
        len_feat = -120;
    else if (len_feat > 120)
        len_feat = 120;

    struct v2_flow_state *fs = bpf_map_lookup_elem(&v2_flow_map, fkey);
    if (!fs) {
        struct v2_flow_state init = {};
        init.pkt_count       = 1;
        init.byte_count      = pkt_len;
        init.last_ts_ns      = now;
        init.last_decay_ns   = now;
        init.ewma_len        = pkt_len;
        init.ewma_iat_us     = 10000;
        init.ewma_log_iat    = 13U << 4; /* ilog2(10000us) in Q4 */
        init.ewma_iat_dev    = 0;
        init.window_pkts     = 1;
        if (pkt_len <= 80U)
            init.small_pkt_count = 1;
        init.last_dport      = dport;
        init.hist_idx        = 1;
        init.verdict         = V2_VERDICT_ALLOW;
        init.recent_lens[0]  = (__s8)len_feat;
        init.recent_iats[0]  = 0;
        if (ip6->nexthdr == IPPROTO_TCP) {
            init.tcp_count = 1;
            if ((tcp_flags & 0x12U) == 0x02U)
                init.syn_count = 1;
            if (tcp_flags & 0x04U)
                init.rst_count = 1;
            if (tcp_flags & 0x01U)
                init.fin_count = 1;
            if (tcp_flags & 0x08U)
                init.psh_count = 1;
        } else if (ip6->nexthdr == IPPROTO_UDP) {
            init.udp_count = 1;
        } else if (ip6->nexthdr == IPPROTO_ICMPV6) {
            init.icmp_count = 1;
        }
        if (bpf_map_update_elem(&v2_flow_map, fkey, &init, BPF_ANY) < 0) {
            v2_inc_stat(V2_STAT_FLOW_ERR);
            return (void *)0;
        }
        v2_inc_stat(V2_STAT_FLOW_PACKETS);
        return bpf_map_lookup_elem(&v2_flow_map, fkey);
    }

    if (fs->verdict == V2_VERDICT_DROP && fs->verdict_ts_ns != 0 &&
        now >= fs->verdict_ts_ns + V2_VERDICT_TTL_NS) {
        fs->verdict         = V2_VERDICT_ALLOW;
        fs->verdict_ts_ns   = 0;
        fs->port_changes    = 0;
        fs->unique_port_xor = 0;
        fs->tcp_count       = 0;
        fs->udp_count       = 0;
        fs->icmp_count      = 0;
        fs->syn_count       = 0;
        fs->rst_count       = 0;
        fs->fin_count       = 0;
        fs->psh_count       = 0;
        fs->small_pkt_count = 0;
        fs->window_pkts     = 0;
        fs->ewma_len        = pkt_len;
        fs->ewma_iat_us     = 10000;
        fs->ewma_log_iat    = 13U << 4;
        fs->ewma_iat_dev    = 0;
        fs->hist_idx        = 0;
        fs->last_decay_ns   = now;
#pragma unroll
        for (int i = 0; i < 16; i++) {
            fs->recent_lens[i] = 0;
            fs->recent_iats[i] = 0;
        }
    } else if (fs->last_decay_ns != 0 && now >= fs->last_decay_ns + V2_FLOW_DECAY_NS) {
        fs->port_changes    >>= 1;
        fs->tcp_count       >>= 1;
        fs->udp_count       >>= 1;
        fs->icmp_count      >>= 1;
        fs->syn_count       >>= 1;
        fs->rst_count       >>= 1;
        fs->fin_count       >>= 1;
        fs->psh_count       >>= 1;
        fs->small_pkt_count >>= 1;
        fs->window_pkts     >>= 1;
        fs->last_decay_ns     = now;
    }

    __u64 delta_us_raw = (now > fs->last_ts_ns) ? ((now - fs->last_ts_ns) / 1000ULL) : 0;
    __u64 delta_us     = delta_us_raw > 1000000ULL ? 1000000ULL : delta_us_raw;
    __u64 delta_us_log = delta_us_raw > 32000000ULL ? 32000000ULL : delta_us_raw;

    fs->pkt_count++;
    fs->window_pkts++;
    fs->byte_count += pkt_len;
    if (pkt_len <= 80U)
        fs->small_pkt_count++;
    fs->last_ts_ns  = now;
    fs->ewma_len    = (fs->ewma_len * 7U + pkt_len) >> 3;
    fs->ewma_iat_us = (fs->ewma_iat_us * 7U + (__u32)delta_us) >> 3;

    __u32 log_q4 = v2_ilog2_u32((__u32)delta_us_log) << 4;
    __u32 dev_q4 = (log_q4 > fs->ewma_log_iat) ? (log_q4 - fs->ewma_log_iat) : (fs->ewma_log_iat - log_q4);
    fs->ewma_log_iat = (fs->ewma_log_iat * 7U + log_q4) >> 3;
    fs->ewma_iat_dev = (fs->ewma_iat_dev * 7U + dev_q4) >> 3;

    if (ip6->nexthdr == IPPROTO_TCP) {
        fs->tcp_count++;
        if ((tcp_flags & 0x12U) == 0x02U)
            fs->syn_count++;
        if (tcp_flags & 0x04U)
            fs->rst_count++;
        if (tcp_flags & 0x01U)
            fs->fin_count++;
        if (tcp_flags & 0x08U)
            fs->psh_count++;
    } else if (ip6->nexthdr == IPPROTO_UDP) {
        fs->udp_count++;
    } else if (ip6->nexthdr == IPPROTO_ICMPV6) {
        fs->icmp_count++;
    }

    if (dport != 0 && dport != fs->last_dport) {
        if (fs->port_changes < 0xFFFFU)
            fs->port_changes++;
        fs->unique_port_xor ^= (__u32)dport;
        fs->last_dport = dport;
    }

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
    return fs;
}

/* Update live per-flow temporal telemetry and return pointer to updated flow state. */
static __always_inline struct v2_flow_state *v2_track_live_flow(struct xdp_md *ctx,
                                                                const struct iphdr *ip,
                                                                __u32 ip_hdr_len) {
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);
    __u32 src_ip   = ip->saddr;
    __u64 now      = bpf_ktime_get_ns();
    __u32 pkt_len  = (__u32)bpf_ntohs(ip->tot_len);
    __u64 max_len  = (__u64)((const __u8 *)data_end - (const __u8 *)ip);
    if (pkt_len > max_len)
        pkt_len = (__u32)max_len;
    __u16 dport     = 0;
    __u8  tcp_flags = 0;

    /* Only parse L4 ports/flags on initial (non-offset) IPv4 fragments. */
    if ((ip->frag_off & bpf_htons(0x1FFF)) == 0) {
        const __u8 *l4 = (const __u8 *)ip + (ip_hdr_len & 0x3CU);
        if (ip->protocol == IPPROTO_UDP) {
            const struct udphdr *u = (const void *)l4;
            if ((const void *)(u + 1) <= data_end)
                dport = bpf_ntohs(u->dest);
        } else if (ip->protocol == IPPROTO_TCP) {
            const struct tcphdr *t = (const void *)l4;
            if ((const void *)(t + 1) <= data_end) {
                dport = bpf_ntohs(t->dest);
                tcp_flags = ((const __u8 *)t)[13];
            }
        }
    }

    __s32 len_feat = (__s32)(pkt_len >> 3) - 60;
    if (len_feat < -120)
        len_feat = -120;
    else if (len_feat > 120)
        len_feat = 120;

    struct v2_flow_key fkey;
    v2_make_flow_key4(src_ip, &fkey);
    struct v2_flow_state *fs = bpf_map_lookup_elem(&v2_flow_map, &fkey);
    if (!fs) {
        struct v2_flow_state init = {};
        init.pkt_count       = 1;
        init.byte_count      = pkt_len;
        init.last_ts_ns      = now;
        init.last_decay_ns   = now;
        init.ewma_len        = pkt_len;
        init.ewma_iat_us     = 10000;
        init.ewma_log_iat    = 13U << 4; /* ilog2(10000us) in Q4 */
        init.ewma_iat_dev    = 0;
        init.window_pkts     = 1;
        if (pkt_len <= 80U)
            init.small_pkt_count = 1;
        init.last_dport      = dport;
        init.hist_idx        = 1;
        init.verdict         = V2_VERDICT_ALLOW;
        init.recent_lens[0]  = (__s8)len_feat;
        init.recent_iats[0]  = 0;
        if (ip->protocol == IPPROTO_TCP) {
            init.tcp_count = 1;
            if ((tcp_flags & 0x12U) == 0x02U)
                init.syn_count = 1;
            if (tcp_flags & 0x04U)
                init.rst_count = 1;
            if (tcp_flags & 0x01U)
                init.fin_count = 1;
            if (tcp_flags & 0x08U)
                init.psh_count = 1;
        } else if (ip->protocol == IPPROTO_UDP) {
            init.udp_count = 1;
        } else if (ip->protocol == IPPROTO_ICMP) {
            init.icmp_count = 1;
        }
        if (bpf_map_update_elem(&v2_flow_map, &fkey, &init, BPF_ANY) < 0) {
            v2_inc_stat(V2_STAT_FLOW_ERR);
            return (void *)0;
        }
        v2_inc_stat(V2_STAT_FLOW_PACKETS);
        return bpf_map_lookup_elem(&v2_flow_map, &fkey);
    }

    if (fs->verdict == V2_VERDICT_DROP && fs->verdict_ts_ns != 0 &&
        now >= fs->verdict_ts_ns + V2_VERDICT_TTL_NS) {
        fs->verdict         = V2_VERDICT_ALLOW;
        fs->verdict_ts_ns   = 0;
        fs->port_changes    = 0;
        fs->unique_port_xor = 0;
        fs->tcp_count       = 0;
        fs->udp_count       = 0;
        fs->icmp_count      = 0;
        fs->syn_count       = 0;
        fs->rst_count       = 0;
        fs->fin_count       = 0;
        fs->psh_count       = 0;
        fs->small_pkt_count = 0;
        fs->window_pkts     = 0;
        fs->ewma_len        = pkt_len;
        fs->ewma_iat_us     = 10000;
        fs->ewma_log_iat    = 13U << 4;
        fs->ewma_iat_dev    = 0;
        fs->hist_idx        = 0;
        fs->last_decay_ns   = now;
#pragma unroll
        for (int i = 0; i < 16; i++) {
            fs->recent_lens[i] = 0;
            fs->recent_iats[i] = 0;
        }
    } else if (fs->last_decay_ns != 0 && now >= fs->last_decay_ns + V2_FLOW_DECAY_NS) {
        fs->port_changes    >>= 1;
        fs->tcp_count       >>= 1;
        fs->udp_count       >>= 1;
        fs->icmp_count      >>= 1;
        fs->syn_count       >>= 1;
        fs->rst_count       >>= 1;
        fs->fin_count       >>= 1;
        fs->psh_count       >>= 1;
        fs->small_pkt_count >>= 1;
        fs->window_pkts     >>= 1;
        fs->last_decay_ns     = now;
    }

    __u64 delta_us_raw = (now > fs->last_ts_ns) ? ((now - fs->last_ts_ns) / 1000ULL) : 0;
    __u64 delta_us     = delta_us_raw > 1000000ULL ? 1000000ULL : delta_us_raw;
    __u64 delta_us_log = delta_us_raw > 32000000ULL ? 32000000ULL : delta_us_raw;

    fs->pkt_count++;
    fs->window_pkts++;
    fs->byte_count += pkt_len;
    if (pkt_len <= 80U)
        fs->small_pkt_count++;
    fs->last_ts_ns  = now;
    fs->ewma_len    = (fs->ewma_len * 7U + pkt_len) >> 3;
    fs->ewma_iat_us = (fs->ewma_iat_us * 7U + (__u32)delta_us) >> 3;

    __u32 log_q4 = v2_ilog2_u32((__u32)delta_us_log) << 4;
    __u32 dev_q4 = (log_q4 > fs->ewma_log_iat) ? (log_q4 - fs->ewma_log_iat) : (fs->ewma_log_iat - log_q4);
    fs->ewma_log_iat = (fs->ewma_log_iat * 7U + log_q4) >> 3;
    fs->ewma_iat_dev = (fs->ewma_iat_dev * 7U + dev_q4) >> 3;

    if (ip->protocol == IPPROTO_TCP) {
        fs->tcp_count++;
        if ((tcp_flags & 0x12U) == 0x02U)
            fs->syn_count++;
        if (tcp_flags & 0x04U)
            fs->rst_count++;
        if (tcp_flags & 0x01U)
            fs->fin_count++;
        if (tcp_flags & 0x08U)
            fs->psh_count++;
    } else if (ip->protocol == IPPROTO_UDP) {
        fs->udp_count++;
    } else if (ip->protocol == IPPROTO_ICMP) {
        fs->icmp_count++;
    }

    if (dport != 0 && dport != fs->last_dport) {
        if (fs->port_changes < 0xFFFFU)
            fs->port_changes++;
        fs->unique_port_xor ^= (__u32)dport;
        fs->last_dport = dport;
    }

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
    return fs;
}

/* Convert live per-flow temporal state into a 64-feature int8 vector (saturating 64-bit math). */
static __always_inline void v2_flow_to_features(const struct v2_flow_state *fs,
                                                __s8 out_feat[V2_IN_DIM]) {
    __s64 rate_feat = 100LL - (__s64)(fs->ewma_iat_us >> 5);
    __s64 len_feat  = (__s64)(fs->ewma_len >> 3) - 60LL;
    __s64 scan_feat = ((__s64)fs->port_changes << 3) - 40LL;
    __u64 pkts_cap  = fs->pkt_count > 1024ULL ? 1024ULL : fs->pkt_count;
    __s64 vol_feat  = ((__s64)pkts_cap << 1) - 40LL;
    __s64 udp_bias  = ((__s64)fs->udp_count << 2) - ((__s64)fs->tcp_count << 2);
    __u64 icmp_cap  = fs->icmp_count > 1024U ? 1024ULL : (__u64)fs->icmp_count;
    __s64 icmp_bias = ((__s64)icmp_cap << 3) - 20LL;
    __u64 byte_sh   = fs->byte_count >> 9;
    if (byte_sh > 1024ULL)
        byte_sh = 1024ULL;
    __s64 byte_feat = (__s64)byte_sh - 40LL;

    __s64 syn_feat = -128LL;
    __s64 rst_feat = -128LL;
    __s64 fin_feat = -128LL;
    __s64 psh_feat = -128LL;
    __s64 syn_psh  = 0LL;
    if (fs->tcp_count > 0) {
        __u64 tc = (__u64)fs->tcp_count;
        syn_feat = (__s64)(((__u64)fs->syn_count * 255ULL) / tc) - 128LL;
        rst_feat = (__s64)(((__u64)fs->rst_count * 255ULL) / tc) - 128LL;
        fin_feat = (__s64)(((__u64)fs->fin_count * 255ULL) / tc) - 128LL;
        psh_feat = (__s64)(((__u64)fs->psh_count * 255ULL) / tc) - 128LL;
        __s64 diff = (__s64)fs->syn_count - (__s64)fs->psh_count;
        if (diff >= 0)
            syn_psh = (__s64)(((__u64)diff * 127ULL) / tc);
        else
            syn_psh = -(__s64)(((__u64)(-diff) * 127ULL) / tc);
    }
    __s64 small_feat = -128LL;
    if (fs->window_pkts > 0) {
        small_feat = (__s64)(((__u64)fs->small_pkt_count * 255ULL) / (__u64)fs->window_pkts) - 128LL;
    }
    __s64 log_iat_feat = 120LL - (__s64)((fs->ewma_log_iat * 5U) >> 3);
    __s64 iat_dev_feat = (__s64)((fs->ewma_iat_dev * 3U) >> 1) - 120LL;

    out_feat[0]  = v2_clamp_s8_s64(rate_feat);
    out_feat[1]  = v2_clamp_s8_s64(len_feat);
    out_feat[2]  = v2_clamp_s8_s64(scan_feat);
    out_feat[3]  = v2_clamp_s8_s64(vol_feat);
    out_feat[4]  = v2_clamp_s8_s64(udp_bias);
    out_feat[5]  = v2_clamp_s8_s64(icmp_bias);
    out_feat[6]  = v2_clamp_s8_s64(byte_feat);
    out_feat[7]  = v2_clamp_s8((__s32)(fs->unique_port_xor & 0x7FU) - 64);
    out_feat[8]  = v2_clamp_s8_s64(syn_feat);
    out_feat[9]  = v2_clamp_s8_s64(rst_feat);
    out_feat[10] = v2_clamp_s8_s64(fin_feat);
    out_feat[11] = v2_clamp_s8_s64(psh_feat);
    out_feat[12] = v2_clamp_s8_s64(small_feat);
    out_feat[13] = v2_clamp_s8_s64(log_iat_feat);
    out_feat[14] = v2_clamp_s8_s64(iat_dev_feat);
    out_feat[15] = v2_clamp_s8_s64(syn_psh);

#pragma unroll
    for (int i = 0; i < 16; i++) {
        __s8 l = fs->recent_lens[i];
        __s8 t = fs->recent_iats[i];
        out_feat[16 + i] = l;
        out_feat[32 + i] = t;
        out_feat[48 + i] = v2_clamp_s8((__s32)t - (__s32)l);
    }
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

/* bpf_loop callback copying 176-byte binary operand (22 x 8-byte words) from packet into ringbuf. */
struct operand_copy_ctx {
    const __u8 *src;
    const void *data_end;
    __u8       *dst;
};

static long v2_copy_operand_cb(__u64 idx, void *ctx) {
    struct operand_copy_ctx *c = ctx;
    if (idx >= (V2_SWARM_OPERAND_MAX / 8))
        return 1;
    __u64 off = idx * 8ULL;
    const __u8 *s = c->src + off;
    if ((const void *)(s + 8) > c->data_end)
        return 1;
    __u8 *d = c->dst + off;
    d[0] = s[0];
    d[1] = s[1];
    d[2] = s[2];
    d[3] = s[3];
    d[4] = s[4];
    d[5] = s[5];
    d[6] = s[6];
    d[7] = s[7];
    return 0;
}

/* bpf_loop callback copying all 272 bytes (34 x 8-byte words) of v2_msg into v2_fwd_rb on FIB miss. */
static long v2_copy_msg272_cb(__u64 idx, void *ctx) {
    struct operand_copy_ctx *c = ctx;
    if (idx >= (V2_FRAME_SIZE / 8))
        return 1;
    __u64 off = idx * 8ULL;
    const __u8 *s = c->src + off;
    if ((const void *)(s + 8) > c->data_end)
        return 1;
    __u8 *d = c->dst + off;
    d[0] = s[0];
    d[1] = s[1];
    d[2] = s[2];
    d[3] = s[3];
    d[4] = s[4];
    d[5] = s[5];
    d[6] = s[6];
    d[7] = s[7];
    return 0;
}

/* bpf_loop callback zeroing body[92..255] (164 bytes) on Hop-1 forward to avoid leaking operand bytes. */
struct zero_ctx {
    __u8       *base;
    const void *data_end;
};

static long v2_zero_fwd_tail_cb(__u64 idx, void *ctx) {
    struct zero_ctx *c = ctx;
    if (idx >= 164ULL)
        return 1;
    __u8 *p = c->base + idx;
    if ((const void *)(p + 1) > c->data_end)
        return 1;
    *p = 0;
    return 0;
}

static __always_inline int v2_emit_fwd_fallback(struct xdp_md *ctx,
                                                const struct v2_msg *msg,
                                                __u32 dst_ip,
                                                __u16 dst_port,
                                                __u8 hop,
                                                __u8 fib_rc) {
    struct v2_fwd_fallback *fb = bpf_ringbuf_reserve(&v2_fwd_rb, sizeof(*fb), 0);
    if (!fb) {
        v2_inc_stat(V2_STAT_RING_DROP_FWD);
        return 0;
    }
    fb->dst_ip   = dst_ip;
    fb->dst_port = dst_port;
    fb->hop      = hop;
    fb->fib_rc   = fib_rc;
    fb->is_ipv6  = 0;
    fb->pad[0]   = 0;
    fb->pad[1]   = 0;
    fb->pad[2]   = 0;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        fb->dst_ip6[i] = 0;
    }
    struct operand_copy_ctx fctx = {
        .src      = (const __u8 *)msg,
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .dst      = fb->frame,
    };
    (void)bpf_loop(V2_FRAME_SIZE / 8, v2_copy_msg272_cb, &fctx, 0);
    bpf_ringbuf_submit(fb, 0);
    v2_inc_stat(V2_STAT_FIB_FALLBACK);
    return 1;
}

static __always_inline int v2_emit_fwd_fallback_v6(struct xdp_md *ctx,
                                                   const struct v2_msg *msg,
                                                   const __u8 dst_ip6[16],
                                                   __u16 dst_port,
                                                   __u8 hop,
                                                   __u8 fib_rc) {
    struct v2_fwd_fallback *fb = bpf_ringbuf_reserve(&v2_fwd_rb, sizeof(*fb), 0);
    if (!fb) {
        v2_inc_stat(V2_STAT_RING_DROP_FWD);
        return 0;
    }
    fb->dst_ip   = 0;
    fb->dst_port = dst_port;
    fb->hop      = hop;
    fb->fib_rc   = fib_rc;
    fb->is_ipv6  = 1;
    fb->pad[0]   = 0;
    fb->pad[1]   = 0;
    fb->pad[2]   = 0;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        fb->dst_ip6[i] = dst_ip6[i];
    }
    struct operand_copy_ctx fctx = {
        .src      = (const __u8 *)msg,
        .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        .dst      = fb->frame,
    };
    (void)bpf_loop(V2_FRAME_SIZE / 8, v2_copy_msg272_cb, &fctx, 0);
    bpf_ringbuf_submit(fb, 0);
    v2_inc_stat(V2_STAT_FIB_FALLBACK);
    return 1;
}

static __always_inline void v2_recompute_l3_l4_csum(struct xdp_md *ctx,
                                                    struct iphdr *ip,
                                                    struct udphdr *udp,
                                                    const struct v2_msg *msg) {
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->check    = 0;
    ip->check    = v2_ipv4_csum(ip);

    udp->check = 0;
    __u32 sum = 0;
    sum += (ip->saddr & 0xFFFFU) + (ip->saddr >> 16);
    sum += (ip->daddr & 0xFFFFU) + (ip->daddr >> 16);
    sum += bpf_htons(IPPROTO_UDP);
    sum += udp->len;
    sum += udp->source;
    sum += udp->dest;
    sum += udp->len;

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

/* ==================== STAGE 0: Entry, Live Inline Defense & Multi-Opcode Dispatcher ==================== */
SEC("xdp")
int xdp_v2_entry(struct xdp_md *ctx) {
    void *data     = (void *)(long)BPF_CORE_READ(ctx, data);
    void *data_end = (void *)(long)BPF_CORE_READ(ctx, data_end);

    struct ethhdr *eth;
    void *l3;
    __be16 proto;
    if (syn_parse_eth_l3(data, data_end, &eth, &l3, &proto) < 0)
        return XDP_PASS;

    if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = l3;
        if ((void *)(ip6 + 1) > data_end || ip6->version != 6)
            return XDP_PASS;
        __u32 src_key = v2_ipv6_flow_key(&ip6->saddr);
        struct udphdr *udp6 = (void *)(ip6 + 1);
        int is_v2_v6 = 0;
        struct v2_msg *msg6 = (void *)0;
        if (ip6->nexthdr == IPPROTO_UDP && (void *)(udp6 + 1) <= data_end &&
            udp6->dest == bpf_htons(V2_PORT)) {
            __u16 ulen = bpf_ntohs(udp6->len);
            if (ulen == sizeof(*udp6) + sizeof(struct v2_msg) &&
                bpf_ntohs(ip6->payload_len) == ulen) {
                msg6 = (void *)(udp6 + 1);
                if ((void *)(msg6 + 1) <= data_end &&
                    msg6->magic == bpf_htonl(V2_MAGIC) &&
                    msg6->version == V2_VERSION) {
                    is_v2_v6 = 1;
                }
            }
        }
        if (!is_v2_v6) {
            struct v2_flow_key fkey6;
            v2_make_flow_key6(ip6->saddr.in6_u.u6_addr8, &fkey6);
            struct v2_flow_state *fs = v2_track_live_flow_v6(ctx, ip6, &fkey6);
            if (!fs)
                return XDP_PASS;
            __u32 zero6 = 0;
            struct v2_model_ctrl *gctrl = bpf_map_lookup_elem(&v2_ctrl_map, &zero6);
            if (!gctrl || !gctrl->inline_enforce)
                return XDP_PASS;
            if (v2_is_allowlisted_v6(&ip6->saddr)) {
                v2_inc_stat(V2_STAT_ALLOWLIST_PASS);
                return XDP_PASS;
            }
            /* Fast-path active DROP verdict within TTL (zero MLP tail-calls, no flapping). */
            if (fs->verdict == V2_VERDICT_DROP) {
                v2_inc_stat(V2_STAT_INLINE_DROP);
                return XDP_DROP;
            }
            __u32 stride = gctrl->eval_stride ? gctrl->eval_stride : 8U;
            if (fs->pkt_count >= stride && (fs->pkt_count % stride) == 0) {
                struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero6);
                __u32 mid = (__u32)(gctrl->inline_model_id & (V2_MAX_MODELS - 1));
                struct v2_model_ctrl *mctrl = bpf_map_lookup_elem(&v2_ctrl_map, &mid);
                if (sc && mctrl) {
                    sc->seq             = (__u32)fs->pkt_count;
                    sc->src_ip          = src_key;
                    sc->src_port        = 0;
                    sc->ingress_ifindex = BPF_CORE_READ(ctx, ingress_ifindex);
                    sc->opcode          = V2_OP_INLINE_AUTO;
                    sc->model_id        = (__u8)mid;
                    sc->active_slot     = (__u8)(mctrl->active_slot & 1U);
                    sc->batch_len       = 1;
                    sc->batch_idx       = 0;
                    sc->is_ipv6         = 1;
                    sc->flow_key        = fkey6;
                    v2_flow_to_features(fs, sc->inputs[0]);
                    v2_inc_stat(V2_STAT_TAIL_CALLS);
                    bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
                    v2_inc_stat(V2_STAT_ERR);
                }
            }
            v2_inc_stat(V2_STAT_INLINE_ALLOW);
            return XDP_PASS;
        }
        if (msg6->opcode & V2_OP_RESP_BIT)
            return XDP_PASS;
        __u32 mid6 = (__u32)(msg6->model_id & (V2_MAX_MODELS - 1));
        struct v2_model_ctrl *ctrl6 = bpf_map_lookup_elem(&v2_ctrl_map, &mid6);
        if (!ctrl6) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }
        v2_inc_stat(V2_STAT_RX_VALID);
        __u8 op6 = msg6->opcode;
        if (op6 == V2_OP_PING) {
            __u64 now = bpf_ktime_get_ns();
            msg6->ack     = msg6->seq;
            msg6->opcode  = op6 | V2_OP_RESP_BIT;
            write_be64(&msg6->body[0], now);
            msg6->body[8]  = (__u8)(ctrl6->active_slot & 1U);
            msg6->body[9]  = V2_MAX_MODELS;
            msg6->body[10] = ctrl6->inline_enforce;
            msg6->body[11] = ctrl6->eval_stride;
            msg6->body[12] = ctrl6->conf_threshold;
            v2_swap_and_csum_v6(ctx, eth, ip6, udp6, msg6);
            v2_inc_stat(V2_STAT_TX_OK);
            return XDP_TX;
        }
        if (op6 == V2_OP_STATS) {
            msg6->ack    = msg6->seq;
            msg6->opcode = op6 | V2_OP_RESP_BIT;
            write_be64(&msg6->body[0],  v2_read_cpu_stat(V2_STAT_RX_VALID));
            write_be64(&msg6->body[8],  v2_read_cpu_stat(V2_STAT_TX_OK));
            write_be64(&msg6->body[16], v2_read_cpu_stat(V2_STAT_POLICY_DROP));
            write_be64(&msg6->body[24], v2_read_cpu_stat(V2_STAT_TAIL_CALLS));
            write_be64(&msg6->body[32], v2_read_cpu_stat(V2_STAT_WEIGHT_UPDATE));
            write_be64(&msg6->body[40], v2_read_cpu_stat(V2_STAT_FLOW_PACKETS));
            write_be64(&msg6->body[48], v2_read_cpu_stat(V2_STAT_RING_EMIT));
            write_be64(&msg6->body[56], v2_read_cpu_stat(V2_STAT_INLINE_ALLOW));
            write_be64(&msg6->body[64], v2_read_cpu_stat(V2_STAT_INLINE_DROP));
            v2_swap_and_csum_v6(ctx, eth, ip6, udp6, msg6);
            v2_inc_stat(V2_STAT_TX_OK);
            return XDP_TX;
        }
        if (op6 == V2_OP_FLOW_RESET) {
            __u32 ctrl_seq6 = 0;
            if (!v2_verify_control_mac(ctx, mid6, ctrl6, msg6, &ctrl_seq6)) {
                v2_inc_stat(V2_STAT_AUTH_FAIL);
                __s8 zout6[V2_OUT_DIM] = {};
                v2_emit_auth_fail(mid6, src_key, udp6->source, bpf_ntohl(msg6->seq), op6,
                                  (__u8)(ctrl6->active_slot & 1U), 0, zout6);
                return XDP_DROP;
            }
            struct v2_flow_key rkey;
            if (msg6->body[16] == 6) {
                v2_make_flow_key6(&msg6->body[17], &rkey);
            } else {
                __be32 tip4 = bpf_htonl(read_be32(&msg6->body[12]));
                if (tip4 != 0)
                    v2_make_flow_key4(tip4, &rkey);
                else
                    v2_make_flow_key6(ip6->saddr.in6_u.u6_addr8, &rkey);
            }
            bpf_map_delete_elem(&v2_flow_map, &rkey);
            v2_inc_stat(V2_STAT_FLOW_RESET);
            __s8 zout6[V2_OUT_DIM] = {};
            v2_emit_event(src_key, udp6->source, bpf_ntohl(msg6->seq), V2_ACT_FLOW_RESET, op6,
                          (__u8)mid6, (__u8)(ctrl6->active_slot & 1U), 0, 255, zout6);
            msg6->ack     = msg6->seq;
            msg6->opcode  = op6 | V2_OP_RESP_BIT;
            msg6->body[0] = 1;
#pragma unroll
            for (int i = 1; i < 24; i++) {
                msg6->body[i] = 0;
            }
            v2_sign_reply(ctx, ctrl6, msg6);
            v2_swap_and_csum_v6(ctx, eth, ip6, udp6, msg6);
            v2_inc_stat(V2_STAT_TX_OK);
            return XDP_TX;
        }
        if (op6 == V2_OP_SWARM_FORWARD) {
            __u32 ctrl_seq6 = 0;
            if (!v2_verify_control_mac(ctx, mid6, ctrl6, msg6, &ctrl_seq6)) {
                v2_inc_stat(V2_STAT_AUTH_FAIL);
                __s8 zout6[V2_OUT_DIM] = {};
                v2_emit_auth_fail(mid6, src_key, udp6->source, bpf_ntohl(msg6->seq), op6,
                                  (__u8)(ctrl6->active_slot & 1U), 0, zout6);
                return XDP_DROP;
            }
            __u32 zero6 = 0;
            struct v2_scratch *sc6 = bpf_map_lookup_elem(&v2_scratch_map, &zero6);
            if (!sc6) {
                v2_inc_stat(V2_STAT_ERR);
                return XDP_PASS;
            }
            sc6->seq             = bpf_ntohl(msg6->seq);
            sc6->task_seq        = ctrl_seq6;
            sc6->src_ip          = src_key;
            sc6->src_port        = udp6->source;
            sc6->ingress_ifindex = BPF_CORE_READ(ctx, ingress_ifindex);
            sc6->opcode          = V2_OP_SWARM_FORWARD;
            sc6->model_id        = (__u8)mid6;
            sc6->active_slot     = (__u8)(ctrl6->active_slot & 1U);
            sc6->subop           = msg6->body[12] & (V2_MAX_MODELS - 1);
            sc6->swarm_flags     = msg6->batch_len & (V2_MAX_PEERS - 1);
            sc6->batch_len       = 1;
            sc6->batch_idx       = 0;
            sc6->is_ipv6         = 1;
            for (int i = 0; i < V2_IN_DIM; i++) {
                sc6->inputs[0][i] = (__s8)msg6->body[16 + i];
            }
            v2_inc_stat(V2_STAT_TAIL_CALLS);
            bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }
        if (op6 != V2_OP_INFER && op6 != V2_OP_BATCH_INFER &&
            op6 != V2_OP_POLICY_ENFORCE && op6 != V2_OP_FLOW_INFER) {
            return XDP_PASS;
        }
        __u32 zero6 = 0;
        struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero6);
        if (!sc) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }
        __u8 blen6 = 1;
        if (op6 == V2_OP_BATCH_INFER) {
            blen6 = msg6->batch_len;
            if (blen6 < 1)
                blen6 = 1;
            else if (blen6 > V2_MAX_BATCH)
                blen6 = V2_MAX_BATCH;
        }
        sc->seq             = bpf_ntohl(msg6->seq);
        sc->src_ip          = src_key;
        sc->src_port        = udp6->source;
        sc->ingress_ifindex = BPF_CORE_READ(ctx, ingress_ifindex);
        sc->opcode          = op6;
        sc->model_id        = (__u8)mid6;
        sc->active_slot     = (__u8)(ctrl6->active_slot & 1U);
        sc->batch_len       = blen6;
        sc->batch_idx       = 0;
        sc->is_ipv6         = 1;
        if (op6 == V2_OP_FLOW_INFER) {
            struct v2_flow_key qkey;
            if (msg6->body[4] == 6) {
                v2_make_flow_key6(&msg6->body[5], &qkey);
            } else {
                __be32 tip4 = bpf_htonl(read_be32(&msg6->body[0]));
                if (tip4 != 0)
                    v2_make_flow_key4(tip4, &qkey);
                else
                    v2_make_flow_key6(ip6->saddr.in6_u.u6_addr8, &qkey);
            }
            struct v2_flow_state *fs = bpf_map_lookup_elem(&v2_flow_map, &qkey);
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
            for (int b = 0; b < V2_MAX_BATCH; b++) {
                if ((__u8)b >= blen6)
                    break;
                for (int i = 0; i < V2_IN_DIM; i++) {
                    sc->inputs[b][i] = (__s8)msg6->body[b * V2_IN_DIM + i];
                }
            }
        }
        v2_inc_stat(V2_STAT_TAIL_CALLS);
        bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    if (proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = l3;
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;
    if (ip->version != 4 || ip->ihl < 5)
        return XDP_PASS;
    __u32 ip_hdr_len = (__u32)ip->ihl * 4U;
    if ((void *)((const __u8 *)ip + ip_hdr_len) > data_end)
        return XDP_PASS;

    struct udphdr *udp = (void *)(ip + 1);
    int is_v2 = 0;
    struct v2_msg *msg = (void *)0;
    if (ip->ihl == 5 && (ip->frag_off & bpf_htons(0x3FFF)) == 0 &&
        !syn_is_invalid_unicast_ipv4(ip->saddr) && !syn_is_invalid_unicast_ipv4(ip->daddr) &&
        ip->protocol == IPPROTO_UDP && (void *)(udp + 1) <= data_end &&
        udp->dest == bpf_htons(V2_PORT)) {
        __u16 ulen = bpf_ntohs(udp->len);
        if (ulen == sizeof(*udp) + sizeof(struct v2_msg) &&
            bpf_ntohs(ip->tot_len) == sizeof(*ip) + ulen) {
            msg = (void *)(udp + 1);
            if ((void *)(msg + 1) <= data_end &&
                msg->magic == bpf_htonl(V2_MAGIC) &&
                msg->version == V2_VERSION) {
                is_v2 = 1;
            }
        }
    }

    if (!is_v2) {
        /* Track real passing L3/L4 traffic (including VLAN/IP-options) and enforce inline ML defense */
        struct v2_flow_state *fs = v2_track_live_flow(ctx, ip, ip_hdr_len);
        if (!fs)
            return XDP_PASS;

        __u32 zero = 0;
        struct v2_model_ctrl *gctrl = bpf_map_lookup_elem(&v2_ctrl_map, &zero);
        if (!gctrl || !gctrl->inline_enforce)
            return XDP_PASS;
        if (v2_is_allowlisted_v4(ip->saddr)) {
            v2_inc_stat(V2_STAT_ALLOWLIST_PASS);
            return XDP_PASS;
        }

        /* Fast-path active DROP verdict within TTL (zero MLP tail-calls, no flapping). */
        if (fs->verdict == V2_VERDICT_DROP) {
            v2_inc_stat(V2_STAT_INLINE_DROP);
            return XDP_DROP;
        }

        __u32 stride = gctrl->eval_stride;
        if (stride == 0)
            stride = 8;

        /* Re-classify live flow via 3-layer MLP every eval_stride packets */
        if (fs->pkt_count >= stride && (fs->pkt_count % stride) == 0) {
            struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero);
            __u32 mid = (__u32)(gctrl->inline_model_id & (V2_MAX_MODELS - 1));
            struct v2_model_ctrl *mctrl = bpf_map_lookup_elem(&v2_ctrl_map, &mid);
            if (sc && mctrl) {
                sc->seq             = (__u32)fs->pkt_count;
                sc->src_ip          = ip->saddr;
                sc->src_port        = 0;
                sc->ingress_ifindex = BPF_CORE_READ(ctx, ingress_ifindex);
                sc->opcode          = V2_OP_INLINE_AUTO;
                sc->model_id        = (__u8)mid;
                sc->active_slot     = (__u8)(mctrl->active_slot & 1U);
                sc->batch_len       = 1;
                sc->batch_idx       = 0;
                sc->is_ipv6         = 0;
                v2_make_flow_key4(ip->saddr, &sc->flow_key);
                v2_flow_to_features(fs, sc->inputs[0]);
                v2_inc_stat(V2_STAT_TAIL_CALLS);
                bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
                v2_inc_stat(V2_STAT_ERR);
            }
        }

        v2_inc_stat(V2_STAT_INLINE_ALLOW);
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
    __s8  zero_out[V2_OUT_DIM] = {};

    /* Fast-path unauthenticated read-only opcodes */
    if (op == V2_OP_PING) {
        __u64 now = bpf_ktime_get_ns();
        msg->ack    = msg->seq;
        msg->opcode = op | V2_OP_RESP_BIT;
        write_be64(&msg->body[0], now);
        msg->body[8]  = (__u8)(ctrl->active_slot & 1U);
        msg->body[9]  = V2_MAX_MODELS;
        msg->body[10] = ctrl->inline_enforce;
        msg->body[11] = ctrl->eval_stride;
        msg->body[12] = ctrl->conf_threshold;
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
        write_be64(&msg->body[56], v2_read_cpu_stat(V2_STAT_INLINE_ALLOW));
        write_be64(&msg->body[64], v2_read_cpu_stat(V2_STAT_INLINE_DROP));
        v2_swap_and_csum(ctx, eth, ip, udp, msg);
        v2_inc_stat(V2_STAT_TX_OK);
        return XDP_TX;
    }

    /* Single shared SipHash-2-4 verification + replay gate for all authenticated control opcodes (0x07..0x0C). */
    __u32 ctrl_seq = 0;
    if (op == V2_OP_WEIGHT_DELTA || op == V2_OP_POLICY_SET || op == V2_OP_FLOW_RESET ||
        op == V2_OP_SWARM_INTENT || op == V2_OP_PLUGIN_EXEC || op == V2_OP_SWARM_FORWARD) {
        if (op == V2_OP_SWARM_INTENT || op == V2_OP_SWARM_FORWARD) {
            __u32 zero_chk = 0;
            if (!bpf_map_lookup_elem(&v2_scratch_map, &zero_chk)) {
                v2_inc_stat(V2_STAT_ERR);
                return XDP_PASS;
            }
        }
        if (!v2_verify_control_mac(ctx, model_id, ctrl, msg, &ctrl_seq)) {
            v2_inc_stat(V2_STAT_AUTH_FAIL);
            __u8 fail_pred = (op == V2_OP_WEIGHT_DELTA) ? (msg->body[12] & (V2_OUT_DIM - 1)) : 0;
            v2_emit_auth_fail(model_id, ip->saddr, udp->source, seq, op,
                              (__u8)ctrl->active_slot, fail_pred, zero_out);
            return XDP_DROP;
        }
        ctrl->update_seq = ctrl_seq;
    }

    /* SipHash-2-4 authenticated control opcodes */
    if (op == V2_OP_WEIGHT_DELTA) {
        __u8 neuron = msg->body[12] & (V2_OUT_DIM - 1);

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

        struct model_copy_ctx cctx = {
            .src = (const __u64 *)cur_m,
            .dst = (__u64 *)next_m,
        };
        (void)bpf_loop(sizeof(struct v2_model) / 8, v2_copy_model_cb, &cctx, 0);

        __s32 db3 = (__s32)read_be32(&msg->body[29]);
#pragma unroll
        for (int j = 0; j < V2_H2_DIM; j++) {
            __s32 nw = (__s32)next_m->w3[neuron][j] + (__s32)((__s8)msg->body[13 + j]);
            if (nw < -127)
                nw = -127;
            else if (nw > 127)
                nw = 127;
            next_m->w3[neuron][j] = (__s8)nw;
        }
        next_m->b3[neuron] = v2_clamp_s32((__s64)next_m->b3[neuron] + (__s64)db3);

        *(volatile __u32 *)&ctrl->active_slot = next_slot;
        v2_inc_stat(V2_STAT_WEIGHT_UPDATE);

        zero_out[0] = (__s8)next_slot;
        v2_emit_event(ip->saddr, udp->source, seq, V2_ACT_WEIGHT_UPDATE, op,
                      (__u8)model_id, (__u8)next_slot, neuron, 255, zero_out);

        msg->ack     = msg->seq;
        msg->opcode  = op | V2_OP_RESP_BIT;
        msg->body[0] = (__u8)next_slot;
        msg->body[1] = neuron;
#pragma unroll
        for (int i = 2; i < 24; i++) {
            msg->body[i] = 0;
        }
        goto sign_reply_tx;
    }

    if (op == V2_OP_POLICY_SET) {
        __u32 new_mask  = read_be32(&msg->body[12]);
        __u8  new_en    = msg->body[16] ? 1 : 0;
        __u8  new_str   = msg->body[17];
        __u8  new_conf  = msg->body[18];
        __u8  new_mid   = msg->body[19] & (V2_MAX_MODELS - 1);
        if (new_str < 1)
            new_str = 1;
        else if (new_str > 64)
            new_str = 64;

        ctrl->policy_mask     = new_mask;
        ctrl->inline_enforce  = new_en;
        ctrl->eval_stride     = new_str;
        ctrl->conf_threshold  = new_conf;
        ctrl->inline_model_id = new_mid;

        /* Mirror inline-defense fields to slot 0 so xdp_v2_entry sees policy updates for any model_id. */
        if (model_id != 0) {
            __u32 zero = 0;
            struct v2_model_ctrl *gctrl = bpf_map_lookup_elem(&v2_ctrl_map, &zero);
            if (gctrl) {
                gctrl->inline_enforce  = new_en;
                gctrl->eval_stride     = new_str;
                gctrl->inline_model_id = new_mid;
                if (new_mid == (__u8)model_id) {
                    gctrl->policy_mask    = new_mask;
                    gctrl->conf_threshold = new_conf;
                }
            }
        }
        v2_inc_stat(V2_STAT_POLICY_SET);

        v2_emit_event(ip->saddr, udp->source, seq, V2_ACT_POLICY_SET, op,
                      (__u8)model_id, (__u8)ctrl->active_slot, new_en, new_conf, zero_out);

        msg->ack     = msg->seq;
        msg->opcode  = op | V2_OP_RESP_BIT;
        msg->body[0] = new_en;
        msg->body[1] = new_str;
        msg->body[2] = new_conf;
        msg->body[3] = new_mid;
#pragma unroll
        for (int i = 4; i < 24; i++) {
            msg->body[i] = 0;
        }
        goto sign_reply_tx;
    }

    if (op == V2_OP_FLOW_RESET) {
        struct v2_flow_key rkey;
        __be32 ev_ip = ip->saddr;
        if (msg->body[16] == 6) {
            v2_make_flow_key6(&msg->body[17], &rkey);
        } else {
            __be32 target_ip = bpf_htonl(read_be32(&msg->body[12]));
            if (target_ip == 0)
                target_ip = ip->saddr;
            ev_ip = target_ip;
            v2_make_flow_key4(target_ip, &rkey);
        }
        bpf_map_delete_elem(&v2_flow_map, &rkey);
        v2_inc_stat(V2_STAT_FLOW_RESET);

        v2_emit_event(ev_ip, udp->source, seq, V2_ACT_FLOW_RESET, op,
                      (__u8)model_id, (__u8)ctrl->active_slot, 0, 255, zero_out);

        msg->ack     = msg->seq;
        msg->opcode  = op | V2_OP_RESP_BIT;
        msg->body[0] = 1;
#pragma unroll
        for (int i = 1; i < 24; i++) {
            msg->body[i] = 0;
        }
        goto sign_reply_tx;
    }

    /* SipHash-2-4 authenticated latent swarm intent: classify via 3-layer MLP */
    if (op == V2_OP_SWARM_INTENT) {
        __u32 zero = 0;
        struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero);
        if (!sc) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }

        __u16 op_len = ((__u16)msg->body[12] << 8) | (__u16)msg->body[13];
        if (op_len > V2_SWARM_OPERAND_MAX)
            op_len = V2_SWARM_OPERAND_MAX;
        __u16 rport = ((__u16)msg->body[14] << 8) | (__u16)msg->body[15];

        sc->seq             = seq;
        sc->task_seq        = ctrl_seq;
        sc->src_ip          = ip->saddr;
        sc->src_port        = udp->source;
        sc->reply_port      = rport;
        sc->operand_len     = op_len;
        sc->subop           = msg->batch_len; /* carries compact subop/hint byte */
        sc->swarm_flags     = 0;
        sc->ingress_ifindex = BPF_CORE_READ(ctx, ingress_ifindex);
        sc->opcode          = V2_OP_SWARM_INTENT;
        sc->model_id        = (__u8)model_id;
        sc->active_slot     = (__u8)(ctrl->active_slot & 1U);
        sc->batch_len       = 1;
        sc->batch_idx       = 0;
        sc->is_ipv6         = 0;

        /* Copy 64-byte quantized latent vector from body[16..79] into scratchpad */
        for (int i = 0; i < V2_IN_DIM; i++) {
            sc->inputs[0][i] = (__s8)msg->body[16 + i];
        }

        v2_inc_stat(V2_STAT_TAIL_CALLS);
        bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    /* SipHash-2-4 authenticated dynamic tail-call into hot-plugged kernel module slot (0..7) */
    if (op == V2_OP_PLUGIN_EXEC) {
        __u32 slot = (__u32)(msg->batch_len & (V2_MAX_PLUGINS - 1));
        v2_inc_stat(V2_STAT_PLUGIN_CALL);
        bpf_tail_call(ctx, &v2_plugins, slot);

        /* Graceful fallback if slot is currently unplugged. Re-parse packet pointers
         * because Linux <= 6.8 eBPF verifiers invalidate pkt pointers across bpf_tail_call. */
        v2_inc_stat(V2_STAT_PLUGIN_MISS);
        if (v2_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0)
            return XDP_PASS;
        msg->ack     = msg->seq;
        msg->opcode  = V2_OP_PLUGIN_EXEC | V2_OP_RESP_BIT;
        msg->body[0] = V2_PLUGIN_NOT_LOADED;
        msg->body[1] = (__u8)slot;
#pragma unroll
        for (int i = 2; i < 24; i++) {
            msg->body[i] = 0;
        }
        goto sign_reply_tx;
    }

    /* SipHash-2-4 authenticated zero-copy XDP-to-XDP 2-node neural forward */
    if (op == V2_OP_SWARM_FORWARD) {
        __u32 zero = 0;
        struct v2_scratch *sc = bpf_map_lookup_elem(&v2_scratch_map, &zero);
        if (!sc) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }

        sc->seq             = seq;
        sc->task_seq        = ctrl_seq;
        sc->src_ip          = ip->saddr;
        sc->src_port        = udp->source;
        sc->ingress_ifindex = BPF_CORE_READ(ctx, ingress_ifindex);
        sc->opcode          = V2_OP_SWARM_FORWARD;
        sc->model_id        = (__u8)model_id;
        sc->active_slot     = (__u8)(ctrl->active_slot & 1U);
        sc->subop           = msg->body[12] & (V2_MAX_MODELS - 1); /* target model_id on peer */
        sc->swarm_flags     = msg->batch_len & (V2_MAX_PEERS - 1); /* peer_slot in v2_peer_map */
        sc->batch_len       = 1;
        sc->batch_idx       = 0;
        sc->is_ipv6         = 0;

        for (int i = 0; i < V2_IN_DIM; i++) {
            sc->inputs[0][i] = (__s8)msg->body[16 + i];
        }

        v2_inc_stat(V2_STAT_TAIL_CALLS);
        bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    goto dispatch_infer;

sign_reply_tx:
    v2_sign_reply(ctx, ctrl, msg);
    v2_swap_and_csum(ctx, eth, ip, udp, msg);
    v2_inc_stat(V2_STAT_TX_OK);
    return XDP_TX;

dispatch_infer:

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
    sc->is_ipv6         = 0;

    if (op == V2_OP_FLOW_INFER) {
        struct v2_flow_key qkey;
        if (msg->body[4] == 6) {
            v2_make_flow_key6(&msg->body[5], &qkey);
        } else {
            __be32 target_ip = bpf_htonl(read_be32(&msg->body[0]));
            if (target_ip == 0)
                target_ip = ip->saddr;
            v2_make_flow_key4(target_ip, &qkey);
        }
        struct v2_flow_state *fs = bpf_map_lookup_elem(&v2_flow_map, &qkey);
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

/* ==================== STAGE 3: Layer 3 (16 -> 8 + Softmax) + Inline Defense / Reply ==================== */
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

    /* Autonomous inline defense verdict for live background traffic */
    if (sc->opcode == V2_OP_INLINE_AUTO) {
        struct v2_model_ctrl *gctrl = bpf_map_lookup_elem(&v2_ctrl_map, &zero);
        __u32 pmask = gctrl ? gctrl->policy_mask : ctrl->policy_mask;
        __u8  base_cth = gctrl ? gctrl->conf_threshold : ctrl->conf_threshold;
        __u8  cth   = v2_effective_conf_thresh(model_id, base_cth);
        __u32 fip   = sc->src_ip;
        struct v2_flow_key fkey = sc->flow_key;
        struct v2_flow_state *fs = bpf_map_lookup_elem(&v2_flow_map, &fkey);

        if ((pmask & (1U << pred)) && conf >= cth) {
            if (fs) {
                fs->verdict       = V2_VERDICT_DROP;
                fs->verdict_ts_ns = bpf_ktime_get_ns();
                fs->last_pred     = pred;
                fs->last_conf     = conf;
            }
            v2_inc_stat(V2_STAT_INLINE_DROP);
            v2_emit_event(fip, 0, sc->seq, V2_ACT_INLINE_DROP, sc->opcode,
                          sc->model_id, sc->active_slot, pred, conf, out);
            return XDP_DROP;
        }
        if (fs) {
            fs->verdict       = V2_VERDICT_ALLOW;
            fs->verdict_ts_ns = 0;
            fs->last_pred     = pred;
            fs->last_conf     = conf;
        }
        v2_inc_stat(V2_STAT_INLINE_ALLOW);
        v2_emit_event(fip, 0, sc->seq, V2_ACT_INLINE_ALLOW, sc->opcode,
                      sc->model_id, sc->active_slot, pred, conf, out);
        return XDP_PASS;
    }

#pragma unroll
    for (int o = 0; o < V2_OUT_DIM; o++) {
        sc->batch_outs[b][o] = out[o];
    }
    sc->batch_preds[b] = pred;
    sc->batch_confs[b] = conf;

    if (sc->batch_idx + 1 < sc->batch_len && sc->batch_idx + 1 < V2_MAX_BATCH) {
        sc->batch_idx++;
        v2_inc_stat(V2_STAT_TAIL_CALLS);
        bpf_tail_call(ctx, &v2_progs, V2_STAGE_L1);
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    /* SipHash-authenticated latent swarm intent: confidence-gate, emit to v2_swarm_rb, XDP_TX ACK */
    if (sc->opcode == V2_OP_SWARM_INTENT) {
        struct ethhdr *eth;
        struct iphdr *ip;
        struct udphdr *udp;
        struct v2_msg *msg;
        if (v2_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }

        __u8 eff_thresh = v2_effective_conf_thresh(model_id, ctrl->conf_threshold);
        __u8 dispatched = 0;
        if (conf >= eff_thresh) {
            struct v2_swarm_event *sev = bpf_ringbuf_reserve(&v2_swarm_rb, sizeof(*sev), 0);
            if (sev) {
                sev->ts_ns       = bpf_ktime_get_ns();
                sev->src_ip      = sc->src_ip;
                sev->seq         = sc->seq;
                sev->task_seq    = sc->task_seq;
                sev->src_port    = sc->src_port;
                sev->reply_port  = sc->reply_port;
                sev->model_id    = sc->model_id;
                sev->active_slot = sc->active_slot;
                sev->pred_class  = pred;
                sev->confidence  = conf;
                sev->operand_len = sc->operand_len;
                sev->subop       = sc->subop;
                sev->flags       = sc->swarm_flags;
#pragma unroll
                for (int o = 0; o < V2_OUT_DIM; o++) {
                    sev->logits[o] = out[o];
                }
                struct operand_copy_ctx octx = {
                    .src      = &msg->body[V2_SWARM_OPERAND_OFF],
                    .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
                    .dst      = sev->operand,
                };
                (void)bpf_loop(V2_SWARM_OPERAND_MAX / 8, v2_copy_operand_cb, &octx, 0);
                bpf_ringbuf_submit(sev, 0);
                dispatched = 1;
                v2_inc_stat(V2_STAT_SWARM_DISP);
                v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_SWARM_DISPATCH,
                              sc->opcode, sc->model_id, sc->active_slot, pred, conf, out);
            } else {
                v2_inc_stat(V2_STAT_RING_DROP_SWARM);
            }
        } else {
            v2_inc_stat(V2_STAT_SWARM_REJ);
            v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_SWARM_REJECT,
                          sc->opcode, sc->model_id, sc->active_slot, pred, conf, out);
        }

        msg->ack       = msg->seq;
        msg->opcode    = V2_OP_SWARM_INTENT | V2_OP_RESP_BIT;
        msg->model_id  = sc->model_id;
        msg->batch_len = 1;
#pragma unroll
        for (int o = 0; o < V2_OUT_DIM; o++) {
            msg->body[o] = (__u8)out[o];
        }
        msg->body[8]  = pred;
        msg->body[9]  = conf;
        msg->body[10] = sc->active_slot;
        msg->body[11] = sc->model_id;
        msg->body[12] = dispatched;
        msg->body[13] = (dispatched == 0 && conf < eff_thresh) ? 1 : 0;
        msg->body[14] = eff_thresh;
        msg->body[15] = 0;
#pragma unroll
        for (int i = 16; i < 24; i++) {
            msg->body[i] = 0;
        }
        v2_sign_reply(ctx, ctrl, msg);

        v2_swap_and_csum(ctx, eth, ip, udp, msg);
        v2_inc_stat(V2_STAT_TX_OK);
        return XDP_TX;
    }

    /* Zero-copy XDP-to-XDP 2-node neural forward: pack 64-D tensor + authenticated Hop-1 MAC, XDP_TX/redirect to peer */
    if (sc->opcode == V2_OP_SWARM_FORWARD) {
        __u32 pslot = (__u32)(sc->swarm_flags & (V2_MAX_PEERS - 1));
        struct v2_peer_route *peer = bpf_map_lookup_elem(&v2_peer_map, &pslot);
        if (!peer || !peer->active) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_DROP;
        }

        if (sc->is_ipv6) {
            if (!peer->is_ipv6) {
                v2_inc_stat(V2_STAT_ERR);
                return XDP_DROP;
            }
            struct ethhdr *eth6;
            struct ipv6hdr *ip6;
            struct udphdr *udp6;
            struct v2_msg *msg6;
            if (v2_parse_packet_v6(ctx, &eth6, &ip6, &udp6, &msg6) < 0) {
                v2_inc_stat(V2_STAT_ERR);
                return XDP_PASS;
            }

            /* Save original client MAC + IPv6:port in body[64..83] + body[92..107]. */
#pragma unroll
            for (int i = 0; i < ETH_ALEN; i++) {
                msg6->body[64 + i] = eth6->h_source[i];
            }
            msg6->body[70] = V2_FWD_MAC_MARKER;
            msg6->body[71] = pred;
            msg6->body[72] = conf;
            msg6->body[73] = sc->active_slot;
            msg6->body[74] = sc->model_id;
            msg6->body[75] = (__u8)pslot;
            msg6->body[77] = 0;
            msg6->body[78] = 0;
            msg6->body[79] = 0;
            msg6->body[80] = 0;

            __u16 orig_spt6 = bpf_ntohs(udp6->source);
            msg6->body[81] = (__u8)((orig_spt6 >> 8) & 0xFFU);
            msg6->body[82] = (__u8)(orig_spt6 & 0xFFU);
            msg6->body[83] = V2_FWD_COORD_MARKER_V6;

            struct in6_addr local_ip6 = ip6->daddr;
#pragma unroll
            for (int i = 0; i < 16; i++) {
                msg6->body[92 + i] = ip6->saddr.in6_u.u6_addr8[i];
            }

            /* Pack Node 1's 64-D quantized neural representation */
#pragma unroll
            for (int i = 0; i < V2_H1_DIM; i++) {
                msg6->body[i] = (__u8)sc->h1[i];
            }
#pragma unroll
            for (int i = 0; i < V2_H2_DIM; i++) {
                msg6->body[32 + i] = (__u8)sc->h2[i];
            }
#pragma unroll
            for (int i = 0; i < V2_OUT_DIM; i++) {
                msg6->body[48 + i] = (__u8)out[i];
            }
            msg6->body[56] = pred;
            msg6->body[57] = conf;
            msg6->body[58] = sc->active_slot;
            msg6->body[59] = sc->model_id;
            msg6->body[60] = (__u8)pslot;
            msg6->body[61] = 1;
            msg6->body[62] = 0;
            msg6->body[63] = 0;

            msg6->opcode    = V2_OP_INFER;
            msg6->model_id  = sc->subop & (V2_MAX_MODELS - 1);
            msg6->batch_len = 1;

            __u32 ingress_if = BPF_CORE_READ(ctx, ingress_ifindex);
            __u32 fib_ifidx  = ingress_if;
            __u8 resolved_fib = 0;
            long frc = -1;
            if (peer->use_fib) {
                struct bpf_fib_lookup fib = {};
                fib.family      = AF_INET6;
                fib.l4_protocol = IPPROTO_UDP;
                fib.sport       = bpf_htons(V2_PORT);
                fib.dport       = peer->dst_port;
                fib.tot_len     = sizeof(*ip6) + bpf_ntohs(ip6->payload_len);
                fib.ifindex     = ingress_if;
#pragma unroll
                for (int i = 0; i < 4; i++) {
                    fib.ipv6_src[i] = local_ip6.in6_u.u6_addr32[i];
                }
                __builtin_memcpy(fib.ipv6_dst, peer->dst_ip6, 16);

                frc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
                if (frc == BPF_FIB_LKUP_RET_SUCCESS) {
#pragma unroll
                    for (int i = 0; i < ETH_ALEN; i++) {
                        eth6->h_dest[i]   = fib.dmac[i];
                        eth6->h_source[i] = fib.smac[i];
                    }
                    fib_ifidx    = fib.ifindex;
                    resolved_fib = 1;
                    v2_inc_stat(V2_STAT_FIB_HIT);
                }
            }
            msg6->body[76] = resolved_fib;

            __u64 fwd_mac6 = v2_compute_fwd_mac(ctx, ctrl, msg6);
            write_be64(&msg6->body[V2_FWD_AUTH_OFF], fwd_mac6);
            struct zero_ctx zctx6 = {
                .base     = &msg6->body[108],
                .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
            };
            (void)bpf_loop(148, v2_zero_fwd_tail_cb, &zctx6, 0);

            if (!resolved_fib) {
                __u8 has_static = peer->dst_mac[0] | peer->dst_mac[1] | peer->dst_mac[2] |
                                  peer->dst_mac[3] | peer->dst_mac[4] | peer->dst_mac[5];
                if (!has_static) {
                    v2_emit_fwd_fallback_v6(ctx, msg6, peer->dst_ip6, peer->dst_port, 1, (__u8)(frc & 0xFF));
                    v2_inc_stat(V2_STAT_XDP_FWD);
                    v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_XDP_FORWARD,
                                  V2_OP_SWARM_FORWARD, sc->model_id, sc->active_slot, pred, conf, out);
                    return XDP_DROP;
                }
#pragma unroll
                for (int i = 0; i < ETH_ALEN; i++) {
                    eth6->h_dest[i]   = peer->dst_mac[i];
                    eth6->h_source[i] = peer->src_mac[i];
                }
            }

            ip6->saddr = local_ip6;
            __builtin_memcpy(ip6->daddr.in6_u.u6_addr8, peer->dst_ip6, 16);
            udp6->source = bpf_htons(V2_PORT);
            udp6->dest   = peer->dst_port;
            v2_recompute_v6_udp_csum(ctx, ip6, udp6, msg6);

            v2_inc_stat(V2_STAT_XDP_FWD);
            v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_XDP_FORWARD,
                          V2_OP_SWARM_FORWARD, sc->model_id, sc->active_slot, pred, conf, out);
            if (resolved_fib && fib_ifidx != 0 && fib_ifidx != ingress_if) {
                long rrc = bpf_redirect(fib_ifidx, 0);
                if (rrc == XDP_REDIRECT) {
                    v2_inc_stat(V2_STAT_TX_OK);
                    return XDP_REDIRECT;
                }
                v2_inc_stat(V2_STAT_ERR);
                return XDP_DROP;
            }
            v2_inc_stat(V2_STAT_TX_OK);
            return XDP_TX;
        }

        if (peer->is_ipv6) {
            v2_inc_stat(V2_STAT_ERR);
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

        /* Save original client MAC + IPv4:port (big-endian) in body[64..83] (rp_filter=1 safe!) */
#pragma unroll
        for (int i = 0; i < ETH_ALEN; i++) {
            msg->body[64 + i] = eth->h_source[i];
        }
        msg->body[70] = V2_FWD_MAC_MARKER;
        msg->body[71] = pred;
        msg->body[72] = conf;
        msg->body[73] = sc->active_slot;
        msg->body[74] = sc->model_id;
        msg->body[75] = (__u8)pslot;

        __u32 orig_sip_h = bpf_ntohl(ip->saddr);
        __u16 orig_spt_h = bpf_ntohs(udp->source);
        __be32 local_ip  = ip->daddr;
        msg->body[77] = (__u8)((orig_sip_h >> 24) & 0xFFU);
        msg->body[78] = (__u8)((orig_sip_h >> 16) & 0xFFU);
        msg->body[79] = (__u8)((orig_sip_h >> 8) & 0xFFU);
        msg->body[80] = (__u8)(orig_sip_h & 0xFFU);
        msg->body[81] = (__u8)((orig_spt_h >> 8) & 0xFFU);
        msg->body[82] = (__u8)(orig_spt_h & 0xFFU);
        msg->body[83] = V2_FWD_COORD_MARKER;

        /* Pack Node 1's 64-D quantized neural representation (h1[32] || h2[16] || out[8] || meta[8]) */
#pragma unroll
        for (int i = 0; i < V2_H1_DIM; i++) {
            msg->body[i] = (__u8)sc->h1[i];
        }
#pragma unroll
        for (int i = 0; i < V2_H2_DIM; i++) {
            msg->body[32 + i] = (__u8)sc->h2[i];
        }
#pragma unroll
        for (int i = 0; i < V2_OUT_DIM; i++) {
            msg->body[48 + i] = (__u8)out[i];
        }
        msg->body[56] = pred;
        msg->body[57] = conf;
        msg->body[58] = sc->active_slot;
        msg->body[59] = sc->model_id;
        msg->body[60] = (__u8)pslot;
        msg->body[61] = 1;
        msg->body[62] = 0;
        msg->body[63] = 0;

        /* Rewrite message for peer's XDP OP_INFER with source-IP-honest L3 header (passes strict rp_filter=1) */
        msg->opcode    = V2_OP_INFER;
        msg->model_id  = sc->subop & (V2_MAX_MODELS - 1);
        msg->batch_len = 1;

        __u32 ingress_if = BPF_CORE_READ(ctx, ingress_ifindex);
        __u32 fib_ifidx  = ingress_if;
        __u8 resolved_fib = 0;
        long frc = -1;
        if (peer->use_fib) {
            struct bpf_fib_lookup fib = {};
            fib.family      = AF_INET;
            fib.l4_protocol = IPPROTO_UDP;
            fib.sport       = bpf_htons(V2_PORT);
            fib.dport       = peer->dst_port;
            fib.tot_len     = bpf_ntohs(ip->tot_len);
            fib.ipv4_src    = local_ip;
            fib.ipv4_dst    = peer->dst_ip;
            fib.ifindex     = ingress_if;

            frc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
            if (frc == BPF_FIB_LKUP_RET_SUCCESS) {
#pragma unroll
                for (int i = 0; i < ETH_ALEN; i++) {
                    eth->h_dest[i]   = fib.dmac[i];
                    eth->h_source[i] = fib.smac[i];
                }
                fib_ifidx    = fib.ifindex;
                resolved_fib = 1;
                v2_inc_stat(V2_STAT_FIB_HIT);
            }
        }
        msg->body[76] = resolved_fib;

        /* Authenticate Hop-1 forwarding metadata with V2_DOMAIN_FWD MAC in body[84..91] and scrub tail. */
        __u64 fwd_mac = v2_compute_fwd_mac(ctx, ctrl, msg);
        write_be64(&msg->body[V2_FWD_AUTH_OFF], fwd_mac);
        struct zero_ctx zctx = {
            .base     = &msg->body[V2_FWD_AUTH_OFF + 8],
            .data_end = (const void *)(long)BPF_CORE_READ(ctx, data_end),
        };
        (void)bpf_loop(164, v2_zero_fwd_tail_cb, &zctx, 0);

        if (!resolved_fib) {
            __u8 has_static = peer->dst_mac[0] | peer->dst_mac[1] | peer->dst_mac[2] |
                              peer->dst_mac[3] | peer->dst_mac[4] | peer->dst_mac[5];
            if (!has_static) {
                /* Cold ARP / NO_NEIGH: hand off losslessly to swarm-node UDP fallback to warm ARP & deliver */
                v2_emit_fwd_fallback(ctx, msg, peer->dst_ip, peer->dst_port, 1, (__u8)(frc & 0xFF));
                v2_inc_stat(V2_STAT_XDP_FWD);
                v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_XDP_FORWARD,
                              V2_OP_SWARM_FORWARD, sc->model_id, sc->active_slot, pred, conf, out);
                return XDP_DROP;
            }
#pragma unroll
            for (int i = 0; i < ETH_ALEN; i++) {
                eth->h_dest[i]   = peer->dst_mac[i];
                eth->h_source[i] = peer->src_mac[i];
            }
        }

        ip->saddr   = local_ip;
        ip->daddr   = peer->dst_ip;
        udp->source = bpf_htons(V2_PORT);
        udp->dest   = peer->dst_port;
        v2_recompute_l3_l4_csum(ctx, ip, udp, msg);

        v2_inc_stat(V2_STAT_XDP_FWD);
        v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_XDP_FORWARD,
                      V2_OP_SWARM_FORWARD, sc->model_id, sc->active_slot, pred, conf, out);
        if (resolved_fib && fib_ifidx != 0 && fib_ifidx != ingress_if) {
            long rrc = bpf_redirect(fib_ifidx, 0);
            if (rrc == XDP_REDIRECT) {
                v2_inc_stat(V2_STAT_TX_OK);
                return XDP_REDIRECT;
            }
            v2_inc_stat(V2_STAT_ERR);
            return XDP_DROP;
        }
        v2_inc_stat(V2_STAT_TX_OK);
        return XDP_TX;
    }

    if (sc->opcode == V2_OP_POLICY_ENFORCE && (ctrl->policy_mask & (1U << pred))) {
        v2_inc_stat(V2_STAT_POLICY_DROP);
        v2_emit_event(sc->src_ip, sc->src_port, sc->seq, V2_ACT_POLICY_DROP,
                      sc->opcode, sc->model_id, sc->active_slot, pred, conf, out);
        return XDP_DROP;
    }

    if (sc->is_ipv6) {
        struct ethhdr *eth6;
        struct ipv6hdr *ip6;
        struct udphdr *udp6;
        struct v2_msg *msg6;
        if (v2_parse_packet_v6(ctx, &eth6, &ip6, &udp6, &msg6) < 0) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_PASS;
        }

        /* Detect & verify IPv6 triangular XDP-to-XDP forwarded OP_INFER. */
        __u8 has_fwd6 = (sc->opcode == V2_OP_INFER && sc->batch_len == 1 &&
                         msg6->body[70] == V2_FWD_MAC_MARKER &&
                         msg6->body[83] == V2_FWD_COORD_MARKER_V6) ? 1 : 0;
        __u8 is_tri6 = 0;
        __u8 hop1_meta6[5] = {};
        struct in6_addr coord_ip6 = ip6->saddr;
        __be16 coord_port6 = udp6->source;
        if (has_fwd6) {
            if (!v2_verify_fwd_mac(ctx, ctrl, msg6)) {
                v2_inc_stat(V2_STAT_AUTH_FAIL);
                v2_emit_auth_fail(model_id, sc->src_ip, udp6->source, sc->seq, sc->opcode,
                                  sc->active_slot, pred, out);
                return XDP_DROP;
            }
            is_tri6 = 1;
            hop1_meta6[0] = msg6->body[71];
            hop1_meta6[1] = msg6->body[72];
            hop1_meta6[2] = msg6->body[73];
            hop1_meta6[3] = msg6->body[74];
            hop1_meta6[4] = msg6->body[75];
#pragma unroll
            for (int i = 0; i < 16; i++) {
                coord_ip6.in6_u.u6_addr8[i] = msg6->body[92 + i];
            }
            __u16 cpt6 = ((__u16)msg6->body[81] << 8) | ((__u16)msg6->body[82]);
            coord_port6 = bpf_htons(cpt6);
            if (syn_is_invalid_unicast_ipv6(&coord_ip6) || cpt6 == 0) {
                v2_inc_stat(V2_STAT_ERR);
                return XDP_DROP;
            }
        }

        __u8 act6 = (sc->opcode == V2_OP_FLOW_INFER) ? V2_ACT_FLOW_INFER : V2_ACT_INFER;
        v2_emit_event(sc->src_ip, sc->src_port, sc->seq, act6,
                      sc->opcode, sc->model_id, sc->active_slot, pred, conf, out);
        msg6->ack       = msg6->seq;
        msg6->opcode    = sc->opcode | V2_OP_RESP_BIT;
        msg6->model_id  = sc->model_id;
        msg6->batch_len = sc->batch_len;
        for (int i = 0; i < V2_MAX_BATCH; i++) {
            if ((__u8)i >= sc->batch_len)
                break;
            __u32 off = (__u32)i * 16U;
#pragma unroll
            for (int o = 0; o < V2_OUT_DIM; o++) {
                msg6->body[off + o] = (__u8)sc->batch_outs[i][o];
            }
            msg6->body[off + 8]  = sc->batch_preds[i];
            msg6->body[off + 9]  = sc->batch_confs[i];
            msg6->body[off + 10] = sc->active_slot;
            msg6->body[off + 11] = sc->model_id;
            msg6->body[off + 12] = is_tri6;
            msg6->body[off + 13] = 0;
            msg6->body[off + 14] = 0;
            msg6->body[off + 15] = 0;
        }
        if (is_tri6) {
            __u32 ingress_if = BPF_CORE_READ(ctx, ingress_ifindex);
            struct in6_addr local_ip6 = ip6->daddr;
            struct bpf_fib_lookup fib = {};
            fib.family      = AF_INET6;
            fib.l4_protocol = IPPROTO_UDP;
            fib.sport       = bpf_htons(V2_PORT);
            fib.dport       = coord_port6;
            fib.tot_len     = sizeof(*ip6) + bpf_ntohs(ip6->payload_len);
            fib.ifindex     = ingress_if;
#pragma unroll
            for (int i = 0; i < 4; i++) {
                fib.ipv6_src[i] = local_ip6.in6_u.u6_addr32[i];
                fib.ipv6_dst[i] = coord_ip6.in6_u.u6_addr32[i];
            }
            long frc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);

            msg6->body[16] = hop1_meta6[0];
            msg6->body[17] = hop1_meta6[1];
            msg6->body[18] = hop1_meta6[2];
            msg6->body[19] = hop1_meta6[3];
            msg6->body[20] = hop1_meta6[4];
            msg6->body[21] = 1;
            msg6->body[22] = (frc == BPF_FIB_LKUP_RET_SUCCESS) ? 1 : 2;
            msg6->body[23] = 0;
            v2_sign_reply(ctx, ctrl, msg6);

            if (frc == BPF_FIB_LKUP_RET_SUCCESS) {
#pragma unroll
                for (int i = 0; i < ETH_ALEN; i++) {
                    eth6->h_dest[i]   = fib.dmac[i];
                    eth6->h_source[i] = fib.smac[i];
                }
                ip6->saddr   = local_ip6;
                ip6->daddr   = coord_ip6;
                udp6->source = bpf_htons(V2_PORT);
                udp6->dest   = coord_port6;
                v2_recompute_v6_udp_csum(ctx, ip6, udp6, msg6);
                v2_inc_stat(V2_STAT_FIB_HIT);
                if (fib.ifindex != 0 && fib.ifindex != ingress_if) {
                    long rrc = bpf_redirect(fib.ifindex, 0);
                    if (rrc == XDP_REDIRECT) {
                        v2_inc_stat(V2_STAT_TX_OK);
                        return XDP_REDIRECT;
                    }
                    v2_inc_stat(V2_STAT_ERR);
                    return XDP_DROP;
                }
                v2_inc_stat(V2_STAT_TX_OK);
                return XDP_TX;
            }
            v2_emit_fwd_fallback_v6(ctx, msg6, coord_ip6.in6_u.u6_addr8, coord_port6, 2, (__u8)(frc & 0xFF));
            return XDP_DROP;
        }
        if (sc->opcode == V2_OP_FLOW_INFER) {
            write_be64(&msg6->body[16], sc->flow_pkts);
            write_be64(&msg6->body[24], sc->flow_bytes);
            msg6->body[32] = (__u8)(sc->flow_ewma_iat_us >> 24);
            msg6->body[33] = (__u8)(sc->flow_ewma_iat_us >> 16);
            msg6->body[34] = (__u8)(sc->flow_ewma_iat_us >> 8);
            msg6->body[35] = (__u8)(sc->flow_ewma_iat_us);
            msg6->body[36] = (__u8)(sc->flow_ewma_len >> 24);
            msg6->body[37] = (__u8)(sc->flow_ewma_len >> 16);
            msg6->body[38] = (__u8)(sc->flow_ewma_len >> 8);
            msg6->body[39] = (__u8)(sc->flow_ewma_len);
            msg6->body[40] = (__u8)(sc->flow_port_changes >> 24);
            msg6->body[41] = (__u8)(sc->flow_port_changes >> 16);
            msg6->body[42] = (__u8)(sc->flow_port_changes >> 8);
            msg6->body[43] = (__u8)(sc->flow_port_changes);
        }
        v2_swap_and_csum_v6(ctx, eth6, ip6, udp6, msg6);
        v2_inc_stat(V2_STAT_TX_OK);
        return XDP_TX;
    }

    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct v2_msg *msg;
    if (v2_parse_packet(ctx, &eth, &ip, &udp, &msg) < 0) {
        v2_inc_stat(V2_STAT_ERR);
        return XDP_PASS;
    }

    /* Detect & cryptographically verify triangular XDP-to-XDP forwarded OP_INFER (blocks reflector/oracle). */
    __u8 has_fwd_markers = (sc->opcode == V2_OP_INFER && sc->batch_len == 1 &&
                            msg->body[70] == V2_FWD_MAC_MARKER &&
                            msg->body[83] == V2_FWD_COORD_MARKER) ? 1 : 0;
    __u8 is_tri_fwd = 0;
    __u8 tri_mac[ETH_ALEN] = {};
    __u8 hop1_meta[5] = {};
    __be32 coord_ip = ip->saddr;
    __be16 coord_port = udp->source;
    __u8 has_coord_addr = 0;
    if (has_fwd_markers) {
        if (!v2_verify_fwd_mac(ctx, ctrl, msg)) {
            v2_inc_stat(V2_STAT_AUTH_FAIL);
            v2_emit_auth_fail(model_id, ip->saddr, udp->source, sc->seq, sc->opcode,
                              sc->active_slot, pred, out);
            return XDP_DROP;
        }
        is_tri_fwd = 1;
#pragma unroll
        for (int i = 0; i < ETH_ALEN; i++) {
            tri_mac[i] = msg->body[64 + i];
        }
        hop1_meta[0] = msg->body[71];
        hop1_meta[1] = msg->body[72];
        hop1_meta[2] = msg->body[73];
        hop1_meta[3] = msg->body[74];
        hop1_meta[4] = msg->body[75];
        __u32 cip_h = ((__u32)msg->body[77] << 24) |
                      ((__u32)msg->body[78] << 16) |
                      ((__u32)msg->body[79] << 8)  |
                      ((__u32)msg->body[80]);
        __u16 cpt_h = ((__u16)msg->body[81] << 8) | ((__u16)msg->body[82]);
        coord_ip   = bpf_htonl(cip_h);
        coord_port = bpf_htons(cpt_h);
        if (syn_is_invalid_unicast_ipv4(coord_ip) || cpt_h == 0) {
            v2_inc_stat(V2_STAT_ERR);
            return XDP_DROP;
        }
        has_coord_addr = 1;
    }

    __u8 act = (sc->opcode == V2_OP_FLOW_INFER) ? V2_ACT_FLOW_INFER : V2_ACT_INFER;
    v2_emit_event(sc->src_ip, sc->src_port, sc->seq, act,
                  sc->opcode, sc->model_id, sc->active_slot, pred, conf, out);

    msg->ack       = msg->seq;
    msg->opcode    = sc->opcode | V2_OP_RESP_BIT;
    msg->model_id  = sc->model_id;
    msg->batch_len = sc->batch_len;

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
        msg->body[off + 12] = is_tri_fwd;
        msg->body[off + 13] = 0;
        msg->body[off + 14] = 0;
        msg->body[off + 15] = 0;
    }

    if (is_tri_fwd) {
        __u32 ingress_if = BPF_CORE_READ(ctx, ingress_ifindex);
        __be32 local_ip = ip->daddr;
        struct bpf_fib_lookup fib = {};
        fib.family      = AF_INET;
        fib.l4_protocol = IPPROTO_UDP;
        fib.sport       = bpf_htons(V2_PORT);
        fib.dport       = coord_port;
        fib.tot_len     = bpf_ntohs(ip->tot_len);
        fib.ipv4_src    = local_ip;
        fib.ipv4_dst    = coord_ip;
        fib.ifindex     = ingress_if;

        long frc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);

        msg->body[16] = hop1_meta[0]; /* hop-1 pred */
        msg->body[17] = hop1_meta[1]; /* hop-1 conf */
        msg->body[18] = hop1_meta[2]; /* hop-1 active_slot */
        msg->body[19] = hop1_meta[3]; /* hop-1 model_id */
        msg->body[20] = hop1_meta[4]; /* hop-1 peer_slot */
        msg->body[21] = 1;            /* hopped = true */
        msg->body[22] = (frc == BPF_FIB_LKUP_RET_SUCCESS) ? 1 : 2; /* 1=XDP FIB fast path, 2=ARP fallback */
        msg->body[23] = 0;
        v2_sign_reply(ctx, ctrl, msg);

        if (frc == BPF_FIB_LKUP_RET_SUCCESS) {
#pragma unroll
            for (int i = 0; i < ETH_ALEN; i++) {
                eth->h_dest[i]   = fib.dmac[i];
                eth->h_source[i] = fib.smac[i];
            }
            ip->saddr   = local_ip;
            ip->daddr   = coord_ip;
            udp->source = bpf_htons(V2_PORT);
            udp->dest   = coord_port;
            v2_recompute_l3_l4_csum(ctx, ip, udp, msg);
            v2_inc_stat(V2_STAT_FIB_HIT);
            if (fib.ifindex != 0 && fib.ifindex != ingress_if) {
                long rrc = bpf_redirect(fib.ifindex, 0);
                if (rrc == XDP_REDIRECT) {
                    v2_inc_stat(V2_STAT_TX_OK);
                    return XDP_REDIRECT;
                }
                v2_inc_stat(V2_STAT_ERR);
                return XDP_DROP;
            }
            v2_inc_stat(V2_STAT_TX_OK);
            return XDP_TX;
        }

        if (has_coord_addr) {
            /* Cold ARP on Hop 2 return: emit signed 272B reply to v2_fwd_rb so swarm-node sends via UDP & warms ARP */
            v2_emit_fwd_fallback(ctx, msg, coord_ip, coord_port, 2, (__u8)(frc & 0xFF));
            return XDP_DROP;
        }
#pragma unroll
        for (int i = 0; i < ETH_ALEN; i++) {
            eth->h_source[i] = tri_mac[i];
        }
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
