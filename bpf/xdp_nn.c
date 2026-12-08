//go:build ignore

#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>

#include "bpf_compat.h"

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

enum syn_stat_idx {
    STAT_RX_VALID   = 0,
    STAT_TX_OK      = 1,
    STAT_DROP_DUP   = 2,
    STAT_REPLAY_DUP = 3,
    STAT_PASS_OTHER = 4,
    STAT_ERR_MAP    = 5,
    STAT_CHAIN_FWD  = 6,
    STAT_MAX        = 7,
};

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

/* Composite peer key so concurrent sockets on the same IPv4 do not collide. */
struct peer_key {
    __u32 src_ip;
    __u16 src_port;
    __u16 pad;
};

struct peer_state {
    __u32 last_seq;
    __s8  last_out[SYN_OUT_DIM];
};

/* Routing metadata for chained two-node XDP inference (Node A). */
struct chain_cfg {
    __u32 out_ifindex;
    __u32 in_ifindex;
    __be32 local_out_ip;
    __be32 next_ip;
    __be32 local_in_ip;
    __u8  local_out_mac[ETH_ALEN];
    __u8  next_mac[ETH_ALEN];
    __u8  local_in_mac[ETH_ALEN];
    __u8  client_mac[ETH_ALEN];
};

/* Double-buffered model map: userspace writes inactive slot, then flips active_map[0]. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, struct nn_model);
} model_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} active_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct chain_cfg);
} chain_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct peer_key);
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

static __always_inline struct nn_model *lookup_active_model(void) {
    __u32 zero = 0;
    __u32 *slot_ptr = bpf_map_lookup_elem(&active_map, &zero);
    if (!slot_ptr)
        return (void *)0;
    __u32 slot = (*slot_ptr) & 1U;
    return bpf_map_lookup_elem(&model_map, &slot);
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

static __always_inline void run_layer1(const struct nn_model *m,
                                       const __s8 input[SYN_IN_DIM],
                                       __s8 hidden[SYN_HID_DIM]) {
    __u32 shift1 = m->shift1;
    if (shift1 > SYN_MAX_SHIFT)
        shift1 = SYN_MAX_SHIFT;

    for (int h = 0; h < SYN_HID_DIM; h++) {
        __s32 acc = m->b1[h];
        for (int i = 0; i < SYN_IN_DIM; i++) {
            acc += (__s32)input[i] * (__s32)m->w1[h][i];
        }
        acc >>= shift1;
        if (acc < 0)
            acc = 0;
        else if (acc > 127)
            acc = 127;
        hidden[h] = (__s8)acc;
    }
}

static __always_inline void run_layer2(const struct nn_model *m,
                                       const __s8 hidden[SYN_HID_DIM],
                                       __s8 out[SYN_OUT_DIM]) {
    __u32 shift2 = m->shift2;
    if (shift2 > SYN_MAX_SHIFT)
        shift2 = SYN_MAX_SHIFT;

    for (int o = 0; o < SYN_OUT_DIM; o++) {
        __s32 acc = m->b2[o];
        for (int h = 0; h < SYN_HID_DIM; h++) {
            acc += (__s32)hidden[h] * (__s32)m->w2[o][h];
        }
        acc >>= shift2;
        if (acc < -128)
            acc = -128;
        else if (acc > 127)
            acc = 127;
        out[o] = (__s8)acc;
    }
}

/* Parse Ethernet + IPv4 (no options) + UDP:9999 + 29-byte syn_msg. */
static __always_inline int parse_syn_packet(struct xdp_md *ctx,
                                            struct ethhdr **eth_out,
                                            struct iphdr **ip_out,
                                            struct udphdr **udp_out,
                                            struct syn_msg **msg_out) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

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
    if (udp->dest != bpf_htons(SYN_PORT))
        return -1;
    if (bpf_ntohs(udp->len) != sizeof(*udp) + sizeof(struct syn_msg))
        return -1;

    struct syn_msg *msg = (void *)(udp + 1);
    if ((void *)(msg + 1) > data_end)
        return -1;
    if (msg->magic != bpf_htonl(SYN_MAGIC))
        return -1;

    *eth_out = eth;
    *ip_out  = ip;
    *udp_out = udp;
    *msg_out = msg;
    return 0;
}

static __always_inline void swap_headers_and_csum(struct ethhdr *eth,
                                                  struct iphdr *ip,
                                                  struct udphdr *udp,
                                                  struct syn_msg *msg) {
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
}

/* Standalone single-node XDP program: runs full 2-layer MLP and returns XDP_TX. */
SEC("xdp")
int xdp_nn_prog(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct syn_msg *msg;

    if (parse_syn_packet(ctx, &eth, &ip, &udp, &msg) < 0) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }
    if (!(msg->flags & SYN_FLAG_REQ)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    __u32 seq = bpf_ntohl(msg->seq);
    if (seq == 0) {
        inc_stat(STAT_DROP_DUP);
        return XDP_DROP;
    }

    inc_stat(STAT_RX_VALID);

    /* Composite (src_ip, src_port) key + RFC 1982 signed 32-bit wraparound */
    struct peer_key pkey = {
        .src_ip   = ip->saddr,
        .src_port = udp->source,
        .pad      = 0,
    };
    struct peer_state *st = bpf_map_lookup_elem(&dedup_map, &pkey);
    __s8 out[SYN_OUT_DIM];

    if (st) {
        __s32 diff = (__s32)(seq - st->last_seq);
        if (diff < 0) {
            inc_stat(STAT_DROP_DUP);
            return XDP_DROP;
        }
        if (diff == 0) {
#pragma unroll
            for (int o = 0; o < SYN_OUT_DIM; o++) {
                out[o] = st->last_out[o];
            }
            inc_stat(STAT_REPLAY_DUP);
            goto build_reply;
        }
    }

    struct nn_model *m = lookup_active_model();
    if (!m) {
        inc_stat(STAT_ERR_MAP);
        return XDP_PASS;
    }

    __s8 input[SYN_IN_DIM];
#pragma unroll
    for (int i = 0; i < SYN_IN_DIM; i++) {
        input[i] = msg->payload[i];
    }

    __s8 hidden[SYN_HID_DIM];
    run_layer1(m, input, hidden);
    run_layer2(m, hidden, out);

    struct peer_state next_st = {};
    next_st.last_seq = seq;
#pragma unroll
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        next_st.last_out[o] = out[o];
    }
    if (bpf_map_update_elem(&dedup_map, &pkey, &next_st, BPF_ANY) < 0) {
        inc_stat(STAT_ERR_MAP);
    }

build_reply:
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

    swap_headers_and_csum(eth, ip, udp, msg);
    inc_stat(STAT_TX_OK);
    return XDP_TX;
}

/* Chained Node A ingress (client -> Node A): Layer 1 + bpf_redirect to Node B. */
SEC("xdp")
int xdp_stage1_in_prog(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct syn_msg *msg;

    if (parse_syn_packet(ctx, &eth, &ip, &udp, &msg) < 0) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }
    if (!(msg->flags & SYN_FLAG_REQ)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    __u32 seq = bpf_ntohl(msg->seq);
    if (seq == 0) {
        inc_stat(STAT_DROP_DUP);
        return XDP_DROP;
    }

    __u32 zero = 0;
    struct chain_cfg *cc = bpf_map_lookup_elem(&chain_map, &zero);
    struct nn_model *m   = lookup_active_model();
    if (!cc || !m) {
        inc_stat(STAT_ERR_MAP);
        return XDP_PASS;
    }

    inc_stat(STAT_RX_VALID);

    __s8 input[SYN_IN_DIM];
#pragma unroll
    for (int i = 0; i < SYN_IN_DIM; i++) {
        input[i] = msg->payload[i];
    }

    __s8 hidden[SYN_HID_DIM];
    run_layer1(m, input, hidden);

    /* Pack hidden[0..7] + original client (saddr, sport) into payload[0..13] */
#pragma unroll
    for (int h = 0; h < SYN_HID_DIM; h++) {
        msg->payload[h] = hidden[h];
    }
    __u32 orig_ip   = ip->saddr;
    __u16 orig_port = udp->source;
    msg->payload[8]  = (__s8)(orig_ip & 0xFFU);
    msg->payload[9]  = (__s8)((orig_ip >> 8) & 0xFFU);
    msg->payload[10] = (__s8)((orig_ip >> 16) & 0xFFU);
    msg->payload[11] = (__s8)((orig_ip >> 24) & 0xFFU);
    msg->payload[12] = (__s8)(orig_port & 0xFFU);
    msg->payload[13] = (__s8)((orig_port >> 8) & 0xFFU);
    msg->payload[14] = 0;
    msg->payload[15] = 0;
    msg->flags       = SYN_FLAG_STAGE2;

    /* Rewrite L2/L3/L4 headers toward Node B and redirect out Node A egress */
#pragma unroll
    for (int i = 0; i < ETH_ALEN; i++) {
        eth->h_source[i] = cc->local_out_mac[i];
        eth->h_dest[i]   = cc->next_mac[i];
    }
    ip->saddr   = cc->local_out_ip;
    ip->daddr   = cc->next_ip;
    ip->ttl     = 64;
    ip->check   = 0;
    ip->check   = ipv4_csum(ip);

    udp->source = bpf_htons(SYN_PORT);
    udp->dest   = bpf_htons(SYN_PORT);
    udp->check  = 0;
    udp->check  = udp_csum_syn(ip, udp, msg);

    inc_stat(STAT_CHAIN_FWD);
    return bpf_redirect(cc->out_ifindex, 0);
}

/* Chained Node A egress return (Node B -> Node A -> client): redirect reply to client. */
SEC("xdp")
int xdp_stage1_out_prog(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct syn_msg *msg;

    if (parse_syn_packet(ctx, &eth, &ip, &udp, &msg) < 0) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }
    if (!(msg->flags & SYN_FLAG_STAGE2_RESP)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    __u32 zero = 0;
    struct chain_cfg *cc = bpf_map_lookup_elem(&chain_map, &zero);
    if (!cc) {
        inc_stat(STAT_ERR_MAP);
        return XDP_PASS;
    }

    __u32 client_ip = ((__u32)(__u8)msg->payload[8]) |
                      ((__u32)(__u8)msg->payload[9] << 8) |
                      ((__u32)(__u8)msg->payload[10] << 16) |
                      ((__u32)(__u8)msg->payload[11] << 24);
    __u16 client_port = ((__u16)(__u8)msg->payload[12]) |
                        ((__u16)(__u8)msg->payload[13] << 8);

    msg->flags = SYN_FLAG_RESP;
#pragma unroll
    for (int i = SYN_OUT_DIM; i < SYN_IN_DIM; i++) {
        msg->payload[i] = 0;
    }

#pragma unroll
    for (int i = 0; i < ETH_ALEN; i++) {
        eth->h_source[i] = cc->local_in_mac[i];
        eth->h_dest[i]   = cc->client_mac[i];
    }
    ip->saddr   = cc->local_in_ip;
    ip->daddr   = client_ip;
    ip->ttl     = 64;
    ip->check   = 0;
    ip->check   = ipv4_csum(ip);

    udp->source = bpf_htons(SYN_PORT);
    udp->dest   = client_port;
    udp->check  = 0;
    udp->check  = udp_csum_syn(ip, udp, msg);

    inc_stat(STAT_TX_OK);
    return bpf_redirect(cc->in_ifindex, 0);
}

/* Chained Node B (receives hidden[0..7] from Node A): Layer 2 + hybrid dedup + XDP_TX. */
SEC("xdp")
int xdp_stage2_prog(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct syn_msg *msg;

    if (parse_syn_packet(ctx, &eth, &ip, &udp, &msg) < 0) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }
    if (!(msg->flags & SYN_FLAG_STAGE2)) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_PASS;
    }

    __u32 seq = bpf_ntohl(msg->seq);
    if (seq == 0) {
        inc_stat(STAT_DROP_DUP);
        return XDP_DROP;
    }

    inc_stat(STAT_RX_VALID);

    /* Deduplicate per original client endpoint carried in payload[8..13] */
    __u32 orig_ip = ((__u32)(__u8)msg->payload[8]) |
                    ((__u32)(__u8)msg->payload[9] << 8) |
                    ((__u32)(__u8)msg->payload[10] << 16) |
                    ((__u32)(__u8)msg->payload[11] << 24);
    __u16 orig_port = ((__u16)(__u8)msg->payload[12]) |
                      ((__u16)(__u8)msg->payload[13] << 8);

    struct peer_key pkey = {
        .src_ip   = orig_ip,
        .src_port = orig_port,
        .pad      = 0,
    };
    struct peer_state *st = bpf_map_lookup_elem(&dedup_map, &pkey);
    __s8 out[SYN_OUT_DIM];

    if (st) {
        __s32 diff = (__s32)(seq - st->last_seq);
        if (diff < 0) {
            inc_stat(STAT_DROP_DUP);
            return XDP_DROP;
        }
        if (diff == 0) {
#pragma unroll
            for (int o = 0; o < SYN_OUT_DIM; o++) {
                out[o] = st->last_out[o];
            }
            inc_stat(STAT_REPLAY_DUP);
            goto build_stage2_reply;
        }
    }

    struct nn_model *m = lookup_active_model();
    if (!m) {
        inc_stat(STAT_ERR_MAP);
        return XDP_PASS;
    }

    __s8 hidden[SYN_HID_DIM];
#pragma unroll
    for (int h = 0; h < SYN_HID_DIM; h++) {
        hidden[h] = msg->payload[h];
    }
    run_layer2(m, hidden, out);

    struct peer_state next_st = {};
    next_st.last_seq = seq;
#pragma unroll
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        next_st.last_out[o] = out[o];
    }
    if (bpf_map_update_elem(&dedup_map, &pkey, &next_st, BPF_ANY) < 0) {
        inc_stat(STAT_ERR_MAP);
    }

build_stage2_reply:
    msg->ack   = msg->seq;
    msg->flags = SYN_FLAG_STAGE2_RESP;
#pragma unroll
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        msg->payload[o] = out[o];
    }
    /* Zero payload[4..7] and [14..15], keeping orig client endpoint in [8..13] */
    msg->payload[4]  = 0;
    msg->payload[5]  = 0;
    msg->payload[6]  = 0;
    msg->payload[7]  = 0;
    msg->payload[14] = 0;
    msg->payload[15] = 0;

    swap_headers_and_csum(eth, ip, udp, msg);
    inc_stat(STAT_TX_OK);
    return XDP_TX;
}

/* Minimal XDP_PASS stub for peer veth to enable native XDPDriverMode XDP_TX/redirect. */
SEC("xdp")
int xdp_pass_prog(struct xdp_md *ctx) {
    (void)ctx;
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";
