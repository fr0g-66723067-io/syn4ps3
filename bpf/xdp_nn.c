//go:build ignore

#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>

#include "bpf_compat.h"

#define SYN_MAGIC     0x53594E34U /* "SYN4" */
#define SYN_PORT      9999
#define SYN_FLAG_REQ  0x01
#define SYN_FLAG_RESP 0x02

#define SYN_IN_DIM    16
#define SYN_HID_DIM   8
#define SYN_OUT_DIM   4
#define SYN_MAX_SHIFT 24

enum syn_stat_idx {
    STAT_RX_VALID   = 0,
    STAT_TX_OK      = 1,
    STAT_DROP_DUP   = 2,
    STAT_REPLAY_DUP = 3,
    STAT_PASS_OTHER = 4,
    STAT_ERR_MAP    = 5,
    STAT_MAX        = 6,
};

struct syn_msg {
    __be32 magic;
    __be32 seq;
    __be32 ack;
    __u8   flags;
    __s8   payload[SYN_IN_DIM];
} __attribute__((packed));

_Static_assert(sizeof(struct syn_msg) == 29, "syn_msg must be 29 bytes");

struct w1_mat {
    __s8 w[SYN_HID_DIM][SYN_IN_DIM];
};

struct b1_vec {
    __s32 b[SYN_HID_DIM];
};

struct w2_mat {
    __s8 w[SYN_OUT_DIM][SYN_HID_DIM];
};

struct b2_vec {
    __s32 b[SYN_OUT_DIM];
};

struct nn_cfg {
    __u32 shift1;
    __u32 shift2;
};

struct peer_state {
    __u32 last_seq;
    __s8  last_out[SYN_OUT_DIM];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct w1_mat);
} w1_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct b1_vec);
} b1_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct w2_mat);
} w2_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct b2_vec);
} b2_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct nn_cfg);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct peer_state);
} dedup_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

static __always_inline void inc_stat(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&stats_map, &idx);
    if (cnt)
        (*cnt)++;
}

static __always_inline __sum16 ipv4_csum(const struct iphdr *ip) {
    const __u16 *p = (const __u16 *)ip;
    __u32 sum = 0;

#pragma unroll
    for (int i = 0; i < 10; i++) {
        sum += p[i];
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

    /* 29-byte packed syn_msg payload */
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

static __always_inline int run_mlp(const __s8 input[SYN_IN_DIM],
                                   __s8 out[SYN_OUT_DIM]) {
    __u32 zero = 0;
    struct w1_mat *w1 = bpf_map_lookup_elem(&w1_map, &zero);
    struct b1_vec *b1 = bpf_map_lookup_elem(&b1_map, &zero);
    struct w2_mat *w2 = bpf_map_lookup_elem(&w2_map, &zero);
    struct b2_vec *b2 = bpf_map_lookup_elem(&b2_map, &zero);
    struct nn_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);

    if (!w1 || !b1 || !w2 || !b2 || !cfg)
        return -1;

    __u32 shift1 = cfg->shift1;
    if (shift1 > SYN_MAX_SHIFT)
        shift1 = SYN_MAX_SHIFT;

    __u32 shift2 = cfg->shift2;
    if (shift2 > SYN_MAX_SHIFT)
        shift2 = SYN_MAX_SHIFT;

    __s8 hidden[SYN_HID_DIM];

    /* Layer 1: 16 -> 8, int32 accumulator, arithmetic shift, integer ReLU */
    for (int h = 0; h < SYN_HID_DIM; h++) {
        __s32 acc = b1->b[h];
        for (int i = 0; i < SYN_IN_DIM; i++) {
            acc += (__s32)input[i] * (__s32)w1->w[h][i];
        }
        acc >>= shift1;
        if (acc < 0)
            acc = 0;
        else if (acc > 127)
            acc = 127;
        hidden[h] = (__s8)acc;
    }

    /* Layer 2: 8 -> 4, int32 accumulator, arithmetic shift, int8 saturation */
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        __s32 acc = b2->b[o];
        for (int h = 0; h < SYN_HID_DIM; h++) {
            acc += (__s32)hidden[h] * (__s32)w2->w[o][h];
        }
        acc >>= shift2;
        if (acc < -128)
            acc = -128;
        else if (acc > 127)
            acc = 127;
        out[o] = (__s8)acc;
    }

    return 0;
}

SEC("xdp")
int xdp_nn_prog(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    /* 1. Ethernet header bounds check */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    /* 2. IPv4 header bounds check (fixed 20-byte header, no options) */
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    if (ip->version != 4 || ip->ihl != 5 || ip->protocol != IPPROTO_UDP) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    /* 3. UDP header bounds check + destination port filter */
    struct udphdr *udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > data_end)
        return XDP_PASS;

    if (udp->dest != bpf_htons(SYN_PORT)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    if (bpf_ntohs(udp->len) != sizeof(*udp) + sizeof(struct syn_msg)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    /* 4. Packed wire frame bounds check */
    struct syn_msg *msg = (void *)(udp + 1);
    if ((void *)(msg + 1) > data_end)
        return XDP_PASS;

    if (msg->magic != bpf_htonl(SYN_MAGIC) || !(msg->flags & SYN_FLAG_REQ)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    __u32 seq = bpf_ntohl(msg->seq);
    if (seq == 0) {
        inc_stat(STAT_DROP_DUP);
        return XDP_DROP;
    }

    inc_stat(STAT_RX_VALID);

    /* 5. Hybrid dedup & idempotent replay state per source IPv4 */
    __u32 peer_key = ip->saddr;
    struct peer_state *st = bpf_map_lookup_elem(&dedup_map, &peer_key);
    __s8 out[SYN_OUT_DIM];

    if (st) {
        if (seq < st->last_seq) {
            inc_stat(STAT_DROP_DUP);
            return XDP_DROP;
        }
        if (seq == st->last_seq) {
#pragma unroll
            for (int o = 0; o < SYN_OUT_DIM; o++) {
                out[o] = st->last_out[o];
            }
            inc_stat(STAT_REPLAY_DUP);
            goto build_reply;
        }
    }

    /* 6. Run fixed-point 2-layer MLP forward pass on payload */
    __s8 input[SYN_IN_DIM];
#pragma unroll
    for (int i = 0; i < SYN_IN_DIM; i++) {
        input[i] = msg->payload[i];
    }

    if (run_mlp(input, out) < 0) {
        inc_stat(STAT_ERR_MAP);
        return XDP_PASS;
    }

    /* Record seq and cached 4-byte output in BPF state map */
    struct peer_state next_st = {};
    next_st.last_seq = seq;
#pragma unroll
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        next_st.last_out[o] = out[o];
    }
    if (bpf_map_update_elem(&dedup_map, &peer_key, &next_st, BPF_ANY) < 0) {
        inc_stat(STAT_ERR_MAP);
    }

build_reply:
    /* 7. Write 4-byte inference output and ack = seq back into packet */
    msg->ack   = msg->seq;
    msg->flags = SYN_FLAG_RESP;
#pragma unroll
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        msg->payload[o] = out[o];
    }
#pragma unroll
    for (int i = SYN_OUT_DIM; i < SYN_IN_DIM; i++) {
        msg->payload[i] = 0;
    }

    /* 8. Swap Ethernet, IPv4, and UDP headers in place */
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
    ip->check     = ipv4_csum(ip);

    __be16 tmp_port = udp->source;
    udp->source     = udp->dest;
    udp->dest       = tmp_port;
    udp->check      = 0;
    udp->check      = udp_csum_syn(ip, udp, msg);

    inc_stat(STAT_TX_OK);
    return XDP_TX;
}

char _license[] SEC("license") = "Dual BSD/GPL";
