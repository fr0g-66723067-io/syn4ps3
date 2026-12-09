/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */
#ifndef SYN4PS3_NN_CORE_H
#define SYN4PS3_NN_CORE_H

/*
 * Shared pure-C fixed-point MLP and packet checksum core compiled identically
 * into both bpf/xdp_nn.c (eBPF CO-RE target) and verify/verify_core.c
 * (host UBSan/ASan/static-analyzer verification harness).
 */

#define SYN_MAGIC            0x53594E34U /* "SYN4" */
#define SYN_PORT             9999
#define SYN_FLAG_REQ         0x01
#define SYN_FLAG_RESP        0x02
#define SYN_FLAG_STAGE2      0x04 /* Node A -> Node B carrying hidden[0..7] + client ep */
#define SYN_FLAG_STAGE2_RESP 0x08 /* Node B -> Node A carrying out[0..3] + client ep */

#define SYN_IN_DIM    16
#define SYN_HID_DIM   8
#define SYN_OUT_DIM   4
#define SYN_MAX_SHIFT 24

/* Ring buffer telemetry action codes */
#define SYN_ACT_INFER     1
#define SYN_ACT_REPLAY    2
#define SYN_ACT_DROP_DUP  3
#define SYN_ACT_CHAIN_FWD 4

struct syn_msg {
    __be32 magic;
    __be32 seq;
    __be32 ack;
    __u8   flags;
    __s8   payload[SYN_IN_DIM];
} __attribute__((packed));

_Static_assert(sizeof(struct syn_msg) == 29, "syn_msg must be 29 bytes");

/* Packed full-model value for atomic double-buffered swaps (216 bytes). */
struct nn_model {
    __s8  w1[SYN_HID_DIM][SYN_IN_DIM];
    __s32 b1[SYN_HID_DIM];
    __s8  w2[SYN_OUT_DIM][SYN_HID_DIM];
    __s32 b2[SYN_OUT_DIM];
    __u32 shift1;
    __u32 shift2;
};

_Static_assert(sizeof(struct nn_model) == 216, "nn_model must be 216 bytes");

static __always_inline __s32 syn_clamp_s32(__s64 v) {
    if (v < -2147483648LL)
        return (-2147483647 - 1);
    if (v > 2147483647LL)
        return 2147483647;
    return (__s32)v;
}

/*
 * Fixed-point Layer 1 (16 -> 8 + ReLU):
 *   Worst-case dot product: 16 * (-128) * (-128) = 262,144 (fits well within int32).
 *   Uses int64 intermediate bias addition clamped to int32 before shift so arbitrary
 *   int32 biases cannot trigger signed-integer-overflow UB.
 */
static __always_inline void run_layer1(const struct nn_model *m,
                                       const __s8 input[SYN_IN_DIM],
                                       __s8 hidden[SYN_HID_DIM]) {
    __u32 shift1 = m->shift1;
    if (shift1 > SYN_MAX_SHIFT)
        shift1 = SYN_MAX_SHIFT;

    for (int h = 0; h < SYN_HID_DIM; h++) {
        __s64 acc64 = (__s64)m->b1[h];
        for (int i = 0; i < SYN_IN_DIM; i++) {
            acc64 += (__s64)input[i] * (__s64)m->w1[h][i];
        }
        __s32 acc = syn_clamp_s32(acc64) >> shift1;
        if (acc < 0)
            acc = 0;
        else if (acc > 127)
            acc = 127;
        hidden[h] = (__s8)acc;
    }
}

/* Fixed-point Layer 2 (8 -> 4 + int8 saturation). */
static __always_inline void run_layer2(const struct nn_model *m,
                                       const __s8 hidden[SYN_HID_DIM],
                                       __s8 out[SYN_OUT_DIM]) {
    __u32 shift2 = m->shift2;
    if (shift2 > SYN_MAX_SHIFT)
        shift2 = SYN_MAX_SHIFT;

    for (int o = 0; o < SYN_OUT_DIM; o++) {
        __s64 acc64 = (__s64)m->b2[o];
        for (int h = 0; h < SYN_HID_DIM; h++) {
            acc64 += (__s64)hidden[h] * (__s64)m->w2[o][h];
        }
        __s32 acc = syn_clamp_s32(acc64) >> shift2;
        if (acc < -128)
            acc = -128;
        else if (acc > 127)
            acc = 127;
        out[o] = (__s8)acc;
    }
}

static __always_inline __u8 nn_argmax(const __s8 out[SYN_OUT_DIM]) {
    __u8 best = 0;
    __s8 best_val = out[0];
    if (out[1] > best_val) {
        best_val = out[1];
        best = 1;
    }
    if (out[2] > best_val) {
        best_val = out[2];
        best = 2;
    }
    if (out[3] > best_val) {
        best = 3;
    }
    return best;
}

static __always_inline __sum16 ipv4_csum(const struct iphdr *ip) {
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

static __always_inline __sum16 udp_csum_syn(const struct iphdr *ip,
                                            const struct udphdr *udp,
                                            const struct syn_msg *msg) {
    __u32 sum = 0;

    /* IPv4 pseudo-header */
    sum += (ip->saddr & 0xFFFFU) + (ip->saddr >> 16);
    sum += (ip->daddr & 0xFFFFU) + (ip->daddr >> 16);
    sum += bpf_htons(IPPROTO_UDP);
    sum += udp->len;

    /* UDP header (udp->check is zeroed prior to call) */
    sum += udp->source;
    sum += udp->dest;
    sum += udp->len;

    /* 29-byte packed syn_msg payload (odd trailing byte zero-padded in LSB on LE) */
    const __u8 *p = (const __u8 *)msg;
#pragma unroll
    for (int i = 0; i < 14; i++) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        sum += (__u32)p[2 * i] | ((__u32)p[2 * i + 1] << 8);
#else
        sum += ((__u32)p[2 * i] << 8) | (__u32)p[2 * i + 1];
#endif
    }
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    sum += (__u32)p[28];
#else
    sum += (__u32)p[28] << 8;
#endif

    sum = (sum & 0xFFFFU) + (sum >> 16);
    sum = (sum & 0xFFFFU) + (sum >> 16);
    __u16 res = (__u16)(~sum);
    return res == 0 ? (__sum16)0xFFFF : (__sum16)res;
}

#endif /* SYN4PS3_NN_CORE_H */
