//go:build ignore
/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */

#include "bpf_compat.h"
#include "nn_core.h"

enum syn_stat_idx {
    STAT_RX_VALID   = 0,
    STAT_TX_OK      = 1,
    STAT_DROP_DUP   = 2,
    STAT_REPLAY_DUP = 3,
    STAT_PASS_OTHER = 4,
    STAT_ERR_MAP    = 5,
    STAT_CHAIN_FWD  = 6,
    STAT_RING_EMIT  = 7,
    STAT_RING_DROP  = 8,
    STAT_MAX        = 9,
};

/* Control state in active_map[0]: active model slot (0|1) + ringbuf telemetry toggle. */
struct active_cfg {
    __u32 slot;
    __u32 telemetry;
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
    __u32  out_ifindex;
    __u32  in_ifindex;
    __be32 local_out_ip;
    __be32 next_ip;
    __be32 local_in_ip;
    __u8   local_out_mac[ETH_ALEN];
    __u8   next_mac[ETH_ALEN];
    __u8   local_in_mac[ETH_ALEN];
    __u8   client_mac[ETH_ALEN];
};

/* Asynchronous ring buffer telemetry record streamed to userspace (32 bytes). */
struct syn_event {
    __u64 ts_ns;
    __u32 src_ip;
    __u32 seq;
    __u32 ingress_ifindex;
    __u16 src_port;
    __u8  action;
    __u8  active_slot;
    __s8  out[SYN_OUT_DIM];
    __u8  pred_class;
    __u8  pad[3];
};

_Static_assert(sizeof(struct syn_event) == 32, "syn_event must be 32 bytes");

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
    __type(value, struct active_cfg);
} active_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct chain_cfg);
} chain_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct peer_key);
    __type(value, struct peer_state);
} dedup_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

/* Lock-free ring buffer for high-throughput asynchronous telemetry export. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events_rb SEC(".maps");

/* Dedicated single-entry ARRAY map for SmartNIC hardware offload (no host-only maps). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct nn_model);
} offload_model_map SEC(".maps");

static __always_inline void inc_stat(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&stats_map, &idx);
    if (cnt)
        (*cnt)++;
}

static __always_inline struct active_cfg *lookup_active_cfg(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&active_map, &zero);
}

static __always_inline struct nn_model *lookup_active_model(__u32 *slot_out,
                                                            __u32 *telem_out) {
    struct active_cfg *ac = lookup_active_cfg();
    if (!ac)
        return (void *)0;
    __u32 slot = ac->slot & 1U;
    if (slot_out)
        *slot_out = slot;
    if (telem_out)
        *telem_out = ac->telemetry;
    return bpf_map_lookup_elem(&model_map, &slot);
}

static __always_inline void emit_event(__u32 telem_enabled,
                                       __u32 ingress_ifindex,
                                       __u32 src_ip,
                                       __u16 src_port,
                                       __u32 seq,
                                       __u8 action,
                                       __u8 active_slot,
                                       const __s8 out[SYN_OUT_DIM]) {
    if (!telem_enabled)
        return;

    struct syn_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        inc_stat(STAT_RING_DROP);
        return;
    }

    ev->ts_ns           = bpf_ktime_get_ns();
    ev->src_ip          = src_ip;
    ev->seq             = seq;
    ev->ingress_ifindex = ingress_ifindex;
    ev->src_port        = src_port;
    ev->action          = action;
    ev->active_slot     = active_slot;
#pragma unroll
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        ev->out[o] = out[o];
    }
    ev->pred_class = nn_argmax(out);
    ev->pad[0]     = 0;
    ev->pad[1]     = 0;
    ev->pad[2]     = 0;

    bpf_ringbuf_submit(ev, 0);
    inc_stat(STAT_RING_EMIT);
}

/* Parse Ethernet (+ optional VLAN) + unfragmented IPv4 (ihl==5) + UDP:9999 + 29-byte syn_msg. */
static __always_inline int parse_syn_packet(struct xdp_md *ctx,
                                            struct ethhdr **eth_out,
                                            struct iphdr **ip_out,
                                            struct udphdr **udp_out,
                                            struct syn_msg **msg_out) {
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
    if (udp->dest != bpf_htons(SYN_PORT))
        return -1;
    __u16 ulen = bpf_ntohs(udp->len);
    if (ulen != sizeof(*udp) + sizeof(struct syn_msg))
        return -1;
    if (bpf_ntohs(ip->tot_len) != sizeof(*ip) + ulen)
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
    ip->frag_off  = 0;
    ip->ttl       = 64;
    ip->check     = 0;
    ip->check     = ipv4_csum(ip);

    __be16 tmp_port = udp->source;
    udp->source     = udp->dest;
    udp->dest       = tmp_port;
    udp->check      = 0;
    udp->check      = udp_csum_syn(ip, udp, msg);
}

/* Standalone single-node XDP program: CO-RE + double-buffered MLP + ringbuf telemetry + XDP_TX. */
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

    __u32 ingress_if = BPF_CORE_READ(ctx, ingress_ifindex);
    __u32 seq        = bpf_ntohl(msg->seq);
    __u32 src_ip     = ip->saddr;
    __u16 src_port   = udp->source;
    __s8 zero_out[SYN_OUT_DIM] = {};

    __u32 slot  = 0;
    __u32 telem = 0;
    struct nn_model *m = lookup_active_model(&slot, &telem);

    if (seq == 0) {
        inc_stat(STAT_DROP_DUP);
        emit_event(telem, ingress_if, src_ip, src_port, seq, SYN_ACT_DROP_DUP, (__u8)slot, zero_out);
        return XDP_DROP;
    }

    inc_stat(STAT_RX_VALID);

    /* Composite (src_ip, src_port) key + RFC 1982 signed 32-bit wraparound */
    struct peer_key pkey = {
        .src_ip   = src_ip,
        .src_port = src_port,
        .pad      = 0,
    };
    struct peer_state *st = bpf_map_lookup_elem(&dedup_map, &pkey);
    __s8 out[SYN_OUT_DIM];
    __u8 act = SYN_ACT_INFER;

    if (st) {
        __s32 diff = (__s32)(seq - st->last_seq);
        if (diff < 0) {
            inc_stat(STAT_DROP_DUP);
            emit_event(telem, ingress_if, src_ip, src_port, seq, SYN_ACT_DROP_DUP, (__u8)slot, zero_out);
            return XDP_DROP;
        }
        if (diff == 0) {
#pragma unroll
            for (int o = 0; o < SYN_OUT_DIM; o++) {
                out[o] = st->last_out[o];
            }
            inc_stat(STAT_REPLAY_DUP);
            act = SYN_ACT_REPLAY;
            goto build_reply;
        }
    }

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
    emit_event(telem, ingress_if, src_ip, src_port, seq, act, (__u8)slot, out);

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
    __u32 slot = 0, telem = 0;
    struct nn_model *m = lookup_active_model(&slot, &telem);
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
    __be32 orig_ip   = ip->saddr;
    __be16 orig_port = udp->source;
    __u32 orig_ip_h   = bpf_ntohl(orig_ip);
    __u16 orig_port_h = bpf_ntohs(orig_port);
    msg->payload[8]  = (__s8)((orig_ip_h >> 24) & 0xFFU);
    msg->payload[9]  = (__s8)((orig_ip_h >> 16) & 0xFFU);
    msg->payload[10] = (__s8)((orig_ip_h >> 8) & 0xFFU);
    msg->payload[11] = (__s8)(orig_ip_h & 0xFFU);
    msg->payload[12] = (__s8)((orig_port_h >> 8) & 0xFFU);
    msg->payload[13] = (__s8)(orig_port_h & 0xFFU);
    msg->payload[14] = 0;
    msg->payload[15] = 0;
    msg->flags       = SYN_FLAG_STAGE2;

    __s8 hidden_preview[SYN_OUT_DIM] = {hidden[0], hidden[1], hidden[2], hidden[3]};
    emit_event(telem, BPF_CORE_READ(ctx, ingress_ifindex), orig_ip, orig_port, seq,
               SYN_ACT_CHAIN_FWD, (__u8)slot, hidden_preview);

#pragma unroll
    for (int i = 0; i < ETH_ALEN; i++) {
        eth->h_source[i] = cc->local_out_mac[i];
        eth->h_dest[i]   = cc->next_mac[i];
    }
    ip->saddr    = cc->local_out_ip;
    ip->daddr    = cc->next_ip;
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->check    = 0;
    ip->check    = ipv4_csum(ip);

    udp->source = bpf_htons(SYN_PORT);
    udp->dest   = bpf_htons(SYN_PORT);
    udp->check  = 0;
    udp->check  = udp_csum_syn(ip, udp, msg);

    long rc = bpf_redirect(cc->out_ifindex, 0);
    if (rc == XDP_REDIRECT)
        inc_stat(STAT_CHAIN_FWD);
    else
        inc_stat(STAT_ERR_MAP);
    return rc;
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
    /* Reject spoofed Stage-2 responses not originating from configured Node B peer */
    if (ip->saddr != cc->next_ip) {
        inc_stat(STAT_PASS_OTHER);
        return XDP_DROP;
    }

    __u32 client_ip_h = ((__u32)(__u8)msg->payload[8] << 24) |
                        ((__u32)(__u8)msg->payload[9] << 16) |
                        ((__u32)(__u8)msg->payload[10] << 8) |
                        ((__u32)(__u8)msg->payload[11]);
    __u16 client_port_h = ((__u16)(__u8)msg->payload[12] << 8) |
                          ((__u16)(__u8)msg->payload[13]);
    __be32 client_ip   = bpf_htonl(client_ip_h);
    __be16 client_port = bpf_htons(client_port_h);
    if (syn_is_invalid_unicast_ipv4(client_ip) || client_port_h == 0) {
        inc_stat(STAT_ERR_MAP);
        return XDP_DROP;
    }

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
    ip->saddr    = cc->local_in_ip;
    ip->daddr    = client_ip;
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->check    = 0;
    ip->check    = ipv4_csum(ip);

    udp->source = bpf_htons(SYN_PORT);
    udp->dest   = client_port;
    udp->check  = 0;
    udp->check  = udp_csum_syn(ip, udp, msg);

    long rc = bpf_redirect(cc->in_ifindex, 0);
    if (rc == XDP_REDIRECT)
        inc_stat(STAT_TX_OK);
    else
        inc_stat(STAT_ERR_MAP);
    return rc;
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

    __u32 ingress_if = BPF_CORE_READ(ctx, ingress_ifindex);
    __u32 seq        = bpf_ntohl(msg->seq);
    __u32 slot = 0, telem = 0;
    struct nn_model *m = lookup_active_model(&slot, &telem);
    __s8 zero_out[SYN_OUT_DIM] = {};

    if (seq == 0) {
        inc_stat(STAT_DROP_DUP);
        return XDP_DROP;
    }

    inc_stat(STAT_RX_VALID);

    __u32 orig_ip_h = ((__u32)(__u8)msg->payload[8] << 24) |
                      ((__u32)(__u8)msg->payload[9] << 16) |
                      ((__u32)(__u8)msg->payload[10] << 8) |
                      ((__u32)(__u8)msg->payload[11]);
    __u16 orig_port_h = ((__u16)(__u8)msg->payload[12] << 8) |
                        ((__u16)(__u8)msg->payload[13]);
    __be32 orig_ip   = bpf_htonl(orig_ip_h);
    __be16 orig_port = bpf_htons(orig_port_h);

    struct peer_key pkey = {
        .src_ip   = orig_ip,
        .src_port = orig_port,
        .pad      = 0,
    };
    struct peer_state *st = bpf_map_lookup_elem(&dedup_map, &pkey);
    __s8 out[SYN_OUT_DIM];
    __u8 act = SYN_ACT_INFER;

    if (st) {
        __s32 diff = (__s32)(seq - st->last_seq);
        if (diff < 0) {
            inc_stat(STAT_DROP_DUP);
            emit_event(telem, ingress_if, orig_ip, orig_port, seq, SYN_ACT_DROP_DUP, (__u8)slot, zero_out);
            return XDP_DROP;
        }
        if (diff == 0) {
#pragma unroll
            for (int o = 0; o < SYN_OUT_DIM; o++) {
                out[o] = st->last_out[o];
            }
            inc_stat(STAT_REPLAY_DUP);
            act = SYN_ACT_REPLAY;
            goto build_stage2_reply;
        }
    }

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
    emit_event(telem, ingress_if, orig_ip, orig_port, seq, act, (__u8)slot, out);

    msg->ack   = msg->seq;
    msg->flags = SYN_FLAG_STAGE2_RESP;
#pragma unroll
    for (int o = 0; o < SYN_OUT_DIM; o++) {
        msg->payload[o] = out[o];
    }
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

/*
 * SmartNIC hardware-offloadable XDP MLP (XDP_FLAGS_HW_MODE / netdevsim):
 * Uses ONLY hardware-offloadable primitives (single BPF_MAP_TYPE_ARRAY +
 * bpf_map_lookup_elem + pure integer MLP + XDP_TX) with zero host-only helpers
 * (no RINGBUF, PERCPU_ARRAY, ktime_get_ns, or bpf_redirect).
 */
SEC("xdp")
int xdp_nn_offload_prog(struct xdp_md *ctx) {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    struct syn_msg *msg;

    if (parse_syn_packet(ctx, &eth, &ip, &udp, &msg) < 0)
        return XDP_PASS;
    if (!(msg->flags & SYN_FLAG_REQ))
        return XDP_PASS;

    __u32 zero = 0;
    struct nn_model *m = bpf_map_lookup_elem(&offload_model_map, &zero);
    if (!m)
        return XDP_PASS;

    __s8 input[SYN_IN_DIM];
#pragma unroll
    for (int i = 0; i < SYN_IN_DIM; i++) {
        input[i] = msg->payload[i];
    }

    __s8 hidden[SYN_HID_DIM];
    __s8 out[SYN_OUT_DIM];
    run_layer1(m, input, hidden);
    run_layer2(m, hidden, out);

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
    return XDP_TX;
}

/* Minimal XDP_PASS stub for peer veth to enable native XDPDriverMode XDP_TX/redirect. */
SEC("xdp")
int xdp_pass_prog(struct xdp_md *ctx) {
    (void)ctx;
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";
