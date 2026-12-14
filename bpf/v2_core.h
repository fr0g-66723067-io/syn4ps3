/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */
#ifndef SYN4PS3_V2_CORE_H
#define SYN4PS3_V2_CORE_H

/*
 * Shared pure-C core for syn4ps3 v2 scalable XDP ML engine:
 *   - 3-layer fixed-point MLP: 64 -> 32 -> 16 -> 8 (2,688 MACs per inference)
 *   - Residual skip connection (32 -> 16 pooled add)
 *   - 256-entry LUT non-linear activation (quantized GELU)
 *   - 256-entry exp LUT integer Softmax confidence (0..255)
 *   - Multi-opcode 272-byte packed wire protocol ("SYN5")
 *
 * Compiled identically into bpf/xdp_v2.c and verify/verify_v2.c (UBSan/ASan).
 */

#define V2_MAGIC       0x53594E35U /* "SYN5" */
#define V2_VERSION     2
#define V2_PORT        9998

#define V2_IN_DIM      64
#define V2_H1_DIM      32
#define V2_H2_DIM      16
#define V2_OUT_DIM     8
#define V2_MAX_SHIFT   24
#define V2_MAX_MODELS  8
#define V2_MAX_BATCH   4
#define V2_BODY_LEN    256 /* 4 * 64 */
#define V2_FRAME_SIZE  272 /* 16 + 256 */

/* Multi-opcode command set */
#define V2_OP_INFER          0x01
#define V2_OP_BATCH_INFER    0x02
#define V2_OP_POLICY_ENFORCE 0x03
#define V2_OP_FLOW_INFER     0x04
#define V2_OP_PING           0x05
#define V2_OP_STATS          0x06
#define V2_OP_WEIGHT_DELTA   0x07
#define V2_OP_POLICY_SET     0x08
#define V2_OP_FLOW_RESET     0x09
#define V2_OP_SWARM_INTENT   0x0A /* SipHash-authenticated int8[64] latent intent + binary operand */
#define V2_OP_PLUGIN_EXEC    0x0B /* SipHash-authenticated tail-call into dynamic BPF plugin slot (0..7) */
#define V2_OP_SWARM_FORWARD  0x0C /* SipHash-authenticated zero-copy XDP-to-XDP 2-node neural forward */
#define V2_OP_INLINE_AUTO    0x7F /* internal sentinel for autonomous live-flow XDP classification */
#define V2_OP_RESP_BIT       0x80

#define V2_SWARM_OPERAND_OFF 80
#define V2_SWARM_OPERAND_MAX 176
#define V2_MAX_PLUGINS       8
#define V2_MAX_PEERS         8
#define V2_PLUGIN_NOT_LOADED 0xFE
#define V2_FWD_MAC_MARKER      0xAA
#define V2_FWD_COORD_MARKER    0x55
#define V2_FWD_COORD_MARKER_V6 0x56
#define V2_FWD_FALLBACK_SIZE   300
#define V2_FWD_AUTH_OFF        84 /* 8-byte Hop-1 SipHash-2-4 MAC in body[84..91] */

/* Domain separation tags for SipHash-2-4 (prepended as an 8-byte domain block). */
#define V2_DOMAIN_CTRL  0x01ULL
#define V2_DOMAIN_REPLY 0x02ULL
#define V2_DOMAIN_FWD   0x03ULL
#define V2_DOMAIN_SWR1  0x04ULL
#define V2_DOMAIN_SYNK  0x05ULL
#define V2_DOMAIN_MAGIC 0x53594E3500000000ULL

/* Model behavior flags */
#define V2_MFLAG_GELU_LUT    0x01
#define V2_MFLAG_RESIDUAL    0x02

/* Live flow autonomous verdict codes */
#define V2_VERDICT_ALLOW     0
#define V2_VERDICT_DROP      1

/* Ringbuf event action codes */
#define V2_ACT_INFER          1
#define V2_ACT_POLICY_DROP    2
#define V2_ACT_WEIGHT_UPDATE  3
#define V2_ACT_AUTH_FAIL      4
#define V2_ACT_FLOW_INFER     5
#define V2_ACT_INLINE_ALLOW   6
#define V2_ACT_INLINE_DROP    7
#define V2_ACT_POLICY_SET     8
#define V2_ACT_FLOW_RESET     9
#define V2_ACT_SWARM_DISPATCH 10
#define V2_ACT_SWARM_REJECT   11
#define V2_ACT_XDP_FORWARD    12

struct v2_msg {
    __be32 magic;
    __u8   version;
    __u8   opcode;
    __u8   model_id;
    __u8   batch_len;
    __be32 seq;
    __be32 ack;
    __u8   body[V2_BODY_LEN];
} __attribute__((packed));

_Static_assert(sizeof(struct v2_msg) == V2_FRAME_SIZE, "v2_msg must be 272 bytes");

struct v2_model {
    __s8  w1[V2_H1_DIM][V2_IN_DIM];   /* 2048 B */
    __s32 b1[V2_H1_DIM];              /*  128 B */
    __s8  w2[V2_H2_DIM][V2_H1_DIM];   /*  512 B */
    __s32 b2[V2_H2_DIM];              /*   64 B */
    __s8  w3[V2_OUT_DIM][V2_H2_DIM];  /*  128 B */
    __s32 b3[V2_OUT_DIM];             /*   32 B */
    __u32 shift1;
    __u32 shift2;
    __u32 shift3;
    __u32 flags;
};

_Static_assert(sizeof(struct v2_model) == 2928, "v2_model must be 2928 bytes");

struct v2_luts {
    __s8  act_lut[256]; /* indexed by (uint8_t)(val + 128), e.g. quantized GELU */
    __u16 exp_lut[256]; /* exp(-(delta)/16.0) * 1024 for delta = max_logit - logit in [0..255] */
};

/* Per-model control state with 128-bit SipHash-2-4 key, optional previous grace key
 * for zero-downtime key rotation, and inline defense policy (shared with plugins). */
struct v2_model_ctrl {
    __u32 active_slot;
    __u32 policy_mask;
    __u32 update_seq;
    __u8  inline_enforce;
    __u8  eval_stride;
    __u8  conf_threshold;
    __u8  inline_model_id;
    __u64 auth_k0;
    __u64 auth_k1;
    __u64 prev_auth_k0;
    __u64 prev_auth_k1;
};

#ifdef SYN4PS3_BPF_COMPAT_H
/* Kernel-owned per-model runtime state (serialized via bpf_spin_lock; never clobbered by userspace). */
struct v2_runtime_state {
    struct bpf_spin_lock lock;
    __u32 last_seq;
    __u64 replay_mask;
    __u64 last_auth_fail_ns;
    __u8  dyn_conf_thresh;
    __u8  pad[7];
};
#endif

/* Per-slot dynamic plugin config + live kernel telemetry & autonomous adaptation triggers (shared map). */
struct v2_plugin_cfg {
    __u32 active;
    __u32 param0;
    __u32 param1;
    __u32 param2;       /* optional secondary parameter (e.g. dual-signature DPI in mod_pattern_guard) */
    __u32 hits;
    __u32 anomaly_hits;
    __u32 ewma_score;   /* fixed-point Q8 (score * 256) */
    __u32 last_score;
    __u32 adapt_thresh; /* if > 0 and anomaly_hits >= adapt_thresh, auto-tighten model conf_threshold */
    __u32 adapt_step;   /* conf_threshold increment per kernel adaptation trigger (default 16) */
    __u32 adapt_events; /* count of autonomous in-kernel threshold tightenings triggered */
};

/* Collision-free 20-byte IPv4/IPv6 flow key for v2_flow_map. */
struct v2_flow_key {
    __u8 family;   /* AF_INET (2) or AF_INET6 (10) */
    __u8 pad[3];
    __u8 addr[16]; /* IPv4 in addr[0..3] (zero-padded), IPv6 in addr[0..15] */
};

/* Peer L2/L3 route entry for zero-copy XDP-to-XDP latent tensor forwarding (OP_SWARM_FORWARD). */
struct v2_peer_route {
    __u32 active;
    __u32 dst_ip;       /* target peer IPv4 address in network byte order (when is_ipv6 == 0) */
    __u16 dst_port;     /* target peer UDP port in network byte order */
    __u8  dst_mac[6];   /* optional static fallback next-hop MAC (zeroed = pure bpf_fib_lookup) */
    __u8  src_mac[6];   /* optional static fallback egress MAC */
    __u8  use_fib;      /* 1 = live kernel bpf_fib_lookup() for same-L2 & cross-subnet L3 routing */
    __u8  is_ipv6;      /* 0 = IPv4 (AF_INET), 1 = IPv6 (AF_INET6) */
    __u8  dst_ip6[16];  /* target peer IPv6 address in network byte order (when is_ipv6 == 1) */
};

static __always_inline __s32 v2_clamp_s32(__s64 v) {
    if (v < -2147483648LL)
        return (-2147483647 - 1);
    if (v > 2147483647LL)
        return 2147483647;
    return (__s32)v;
}

static __always_inline __s8 v2_clamp_s8(__s32 v) {
    if (v < -128)
        return -128;
    if (v > 127)
        return 127;
    return (__s8)v;
}

static __always_inline __s8 v2_clamp_s8_s64(__s64 v) {
    if (v < -128LL)
        return -128;
    if (v > 127LL)
        return 127;
    return (__s8)v;
}

static __always_inline __s8 v2_activate(__s32 v, __u32 mflags, const struct v2_luts *luts) {
    __s8 clamped = v2_clamp_s8(v);
    if ((mflags & V2_MFLAG_GELU_LUT) && luts) {
        /* Unsigned XOR 0x80 == (clamped + 128) in [0..255], preventing signed-offset folding */
        __u32 idx = ((__u32)(__u8)clamped) ^ 0x80U;
        return luts->act_lut[idx];
    }
    /* ReLU fallback */
    if (clamped < 0)
        return 0;
    return clamped;
}

static __always_inline __s8 v2_eval_l1_neuron(const struct v2_model *m,
                                              const struct v2_luts *luts,
                                              const __s8 input[V2_IN_DIM],
                                              __u32 h) {
    __u32 sh = m->shift1;
    if (sh > V2_MAX_SHIFT)
        sh = V2_MAX_SHIFT;

    __s64 acc64 = (__s64)m->b1[h];
    for (int i = 0; i < V2_IN_DIM; i++) {
        acc64 += (__s64)input[i] * (__s64)m->w1[h][i];
    }
    __s32 acc = v2_clamp_s32(acc64) >> sh;
    return v2_activate(acc, m->flags, luts);
}

static __always_inline __s8 v2_eval_l2_neuron(const struct v2_model *m,
                                              const struct v2_luts *luts,
                                              const __s8 h1[V2_H1_DIM],
                                              __u32 j) {
    __u32 sh = m->shift2;
    if (sh > V2_MAX_SHIFT)
        sh = V2_MAX_SHIFT;

    __s64 acc64 = (__s64)m->b2[j];
    for (int i = 0; i < V2_H1_DIM; i++) {
        acc64 += (__s64)h1[i] * (__s64)m->w2[j][i];
    }
    __s32 acc = v2_clamp_s32(acc64) >> sh;
    __s32 act = (__s32)v2_activate(acc, m->flags, luts);

    /* Pooled residual skip connection: h2[j] += (h1[2*j] + h1[2*j+1]) >> 1 */
    if (m->flags & V2_MFLAG_RESIDUAL) {
        __u32 p0 = (j * 2U) & 31U;
        __u32 p1 = (p0 + 1U) & 31U;
        __s32 skip = ((__s32)h1[p0] + (__s32)h1[p1]) >> 1;
        act += skip;
    }
    return v2_clamp_s8(act);
}

static __always_inline void v2_eval_l3_and_softmax(const struct v2_model *m,
                                                   const struct v2_luts *luts,
                                                   const __s8 h2[V2_H2_DIM],
                                                   __s8 out[V2_OUT_DIM],
                                                   __u8 *pred_out,
                                                   __u8 *conf_out) {
    __u32 sh = m->shift3;
    if (sh > V2_MAX_SHIFT)
        sh = V2_MAX_SHIFT;

    __u8 best = 0;
    __s8 best_val = -128;

    for (int o = 0; o < V2_OUT_DIM; o++) {
        __s64 acc64 = (__s64)m->b3[o];
        for (int j = 0; j < V2_H2_DIM; j++) {
            acc64 += (__s64)h2[j] * (__s64)m->w3[o][j];
        }
        __s32 acc = v2_clamp_s32(acc64) >> sh;
        __s8 v = v2_clamp_s8(acc);
        out[o] = v;
        if (o == 0 || v > best_val) {
            best_val = v;
            best = (__u8)o;
        }
    }

    *pred_out = best;

    /* Pure-integer Softmax confidence via exp_lut: conf = round(255 * exp(0) / sum(exp(v - max))) */
    __u32 denom = 0;
    __u32 num   = 1024;
    if (luts) {
        num = luts->exp_lut[0];
        if (num == 0)
            num = 1024;
        for (int o = 0; o < V2_OUT_DIM; o++) {
            __s32 delta = (__s32)best_val - (__s32)out[o];
            if (delta < 0)
                delta = 0;
            else if (delta > 255)
                delta = 255;
            denom += luts->exp_lut[(__u32)delta & 0xFFU];
        }
    }
    if (denom == 0) {
        *conf_out = 255;
    } else {
        __u32 c = (num * 255U) / denom;
        if (c > 255U)
            c = 255U;
        *conf_out = (__u8)c;
    }
}

static __always_inline __sum16 v2_ipv4_csum(const struct iphdr *ip) {
    const __u8 *p = (const __u8 *)ip;
    __u32 sum = 0;
#pragma unroll
    for (int i = 0; i < 10; i++) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        sum += (__u32)p[2 * i] | ((__u32)p[2 * i + 1] << 8);
#else
        sum += ((__u32)p[2 * i] << 8) | (__u32)p[2 * i + 1];
#endif
    }
    sum = (sum & 0xFFFFU) + (sum >> 16);
    sum = (sum & 0xFFFFU) + (sum >> 16);
    return (__sum16)(~sum);
}

/*
 * Standard SipHash-2-4 (64-bit keyed MAC, 128-bit key k0/k1) in pure integer ARX ops.
 * Used inside XDP to cryptographically authenticate OP_WEIGHT_DELTA, OP_POLICY_SET,
 * and OP_FLOW_RESET frames against spoofing and tampering.
 */
static __always_inline __u64 v2_rotl64(__u64 x, __u32 b) {
    return (x << b) | (x >> (64U - b));
}

#define V2_SIPROUND(v0, v1, v2, v3)     \
    do {                                \
        (v0) += (v1);                   \
        (v1) = v2_rotl64((v1), 13);     \
        (v1) ^= (v0);                   \
        (v0) = v2_rotl64((v0), 32);     \
        (v2) += (v3);                   \
        (v3) = v2_rotl64((v3), 16);     \
        (v3) ^= (v2);                   \
        (v0) += (v3);                   \
        (v3) = v2_rotl64((v3), 21);     \
        (v3) ^= (v0);                   \
        (v2) += (v1);                   \
        (v1) = v2_rotl64((v1), 17);     \
        (v1) ^= (v2);                   \
        (v2) = v2_rotl64((v2), 32);     \
    } while (0)

static __always_inline __u64 v2_load_le64(const __u8 *p) {
    return ((__u64)p[0])       |
           ((__u64)p[1] << 8)  |
           ((__u64)p[2] << 16) |
           ((__u64)p[3] << 24) |
           ((__u64)p[4] << 32) |
           ((__u64)p[5] << 40) |
           ((__u64)p[6] << 48) |
           ((__u64)p[7] << 56);
}

/* Incremental SipHash-2-4 state enabling bpf_loop full-frame (256B) authentication in XDP. */
struct v2_sip_state {
    __u64 v0;
    __u64 v1;
    __u64 v2;
    __u64 v3;
};

static __always_inline void v2_sip_init(struct v2_sip_state *s, __u64 k0, __u64 k1) {
    s->v0 = 0x736f6d6570736575ULL ^ k0;
    s->v1 = 0x646f72616e646f6dULL ^ k1;
    s->v2 = 0x6c7967656e657261ULL ^ k0;
    s->v3 = 0x7465646279746573ULL ^ k1;
}

/* Make SipHash round compression a static subprogram when compiling BPF to keep compile time & bytecode tiny. */
#ifdef SYN4PS3_BPF_COMPAT_H
#define V2_SIP_FN static __attribute__((noinline))
#else
#define V2_SIP_FN static __always_inline
#endif

V2_SIP_FN void v2_sip_compress(struct v2_sip_state *s, __u64 m) {
    s->v3 ^= m;
    V2_SIPROUND(s->v0, s->v1, s->v2, s->v3);
    V2_SIPROUND(s->v0, s->v1, s->v2, s->v3);
    s->v0 ^= m;
}

V2_SIP_FN __u64 v2_sip_finish(struct v2_sip_state *s, __u64 total_len) {
    __u64 b = (total_len & 0xFFULL) << 56;
    v2_sip_compress(s, b);
    s->v2 ^= 0xffULL;
    V2_SIPROUND(s->v0, s->v1, s->v2, s->v3);
    V2_SIPROUND(s->v0, s->v1, s->v2, s->v3);
    V2_SIPROUND(s->v0, s->v1, s->v2, s->v3);
    V2_SIPROUND(s->v0, s->v1, s->v2, s->v3);
    return s->v0 ^ s->v1 ^ s->v2 ^ s->v3;
}

static __always_inline void v2_sip_init_domain(struct v2_sip_state *s, __u64 k0, __u64 k1, __u64 domain) {
    v2_sip_init(s, k0, k1);
    v2_sip_compress(s, V2_DOMAIN_MAGIC | (domain & 0xFFULL));
}

/* SipHash-2-4 over a 256-byte (32 x 8-byte) full control frame with domain separation. */
static __always_inline __u64 v2_siphash24_256_domain(__u64 k0, __u64 k1, __u64 domain, const __u8 msg[256]) {
    struct v2_sip_state s;
    v2_sip_init_domain(&s, k0, k1, domain);
    for (int blk = 0; blk < 32; blk++) {
        v2_sip_compress(&s, v2_load_le64(&msg[blk * 8]));
    }
    return v2_sip_finish(&s, 264ULL);
}

/* SipHash-2-4 over a 256-byte (32 x 8-byte) full control frame (unprefixed reference). */
static __always_inline __u64 v2_siphash24_256(__u64 k0, __u64 k1, const __u8 msg[256]) {
    struct v2_sip_state s;
    v2_sip_init(&s, k0, k1);
    for (int blk = 0; blk < 32; blk++) {
        v2_sip_compress(&s, v2_load_le64(&msg[blk * 8]));
    }
    return v2_sip_finish(&s, 256ULL);
}

/* SipHash-2-4 over a 32-byte (4 x 8-byte) message with domain separation. */
static __always_inline __u64 v2_siphash24_32_domain(__u64 k0, __u64 k1, __u64 domain, const __u8 msg[32]) {
    struct v2_sip_state s;
    v2_sip_init_domain(&s, k0, k1, domain);
    v2_sip_compress(&s, v2_load_le64(&msg[0]));
    v2_sip_compress(&s, v2_load_le64(&msg[8]));
    v2_sip_compress(&s, v2_load_le64(&msg[16]));
    v2_sip_compress(&s, v2_load_le64(&msg[24]));
    return v2_sip_finish(&s, 40ULL);
}

/* SipHash-2-4 over a 32-byte (4 x 8-byte) message (unprefixed reference). */
static __always_inline __u64 v2_siphash24_32(__u64 k0, __u64 k1, const __u8 msg[32]) {
    struct v2_sip_state s;
    v2_sip_init(&s, k0, k1);
    v2_sip_compress(&s, v2_load_le64(&msg[0]));
    v2_sip_compress(&s, v2_load_le64(&msg[8]));
    v2_sip_compress(&s, v2_load_le64(&msg[16]));
    v2_sip_compress(&s, v2_load_le64(&msg[24]));
    return v2_sip_finish(&s, 32ULL);
}

/*
 * Check and advance a 64-entry RFC-1982-style sliding replay window.
 * Caller must hold the protecting lock (e.g. bpf_spin_lock).
 * Returns 1 if seq is fresh and accepted, 0 if replay/too old/zero.
 */
static __always_inline int v2_replay_accept(__u32 seq, __u32 *last_seq, __u64 *mask) {
    if (seq == 0)
        return 0;
    if (*last_seq == 0 && *mask == 0) {
        *last_seq = seq;
        *mask = 1ULL;
        return 1;
    }
    __s32 diff = (__s32)(seq - *last_seq);
    if (diff > 0) {
        __u32 shift = (__u32)diff;
        if (shift >= 64U)
            *mask = 1ULL;
        else
            *mask = (*mask << shift) | 1ULL;
        *last_seq = seq;
        return 1;
    }
    __u32 behind = (__u32)(-diff);
    if (behind >= 64U)
        return 0;
    __u64 bit = 1ULL << behind;
    if (*mask & bit)
        return 0;
    *mask |= bit;
    return 1;
}

#endif /* SYN4PS3_V2_CORE_H */
