/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */
#ifndef SYN4PS3_BPF_COMPAT_H
#define SYN4PS3_BPF_COMPAT_H

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define SEC(NAME) __attribute__((section(NAME), used))

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif

#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif

#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif

#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif

#ifndef BPF_ANY
#define BPF_ANY 0
#endif

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

static __always_inline int syn_is_invalid_unicast_ipv6(const struct in6_addr *a) {
    __u32 w0 = a->in6_u.u6_addr32[0];
    __u32 w1 = a->in6_u.u6_addr32[1];
    __u32 w2 = a->in6_u.u6_addr32[2];
    __u32 w3 = a->in6_u.u6_addr32[3];
    if ((w0 | w1 | w2 | w3) == 0U)
        return 1; /* :: unspecified */
    if (a->in6_u.u6_addr8[0] == 0xFFU)
        return 1; /* ff00::/8 multicast */
    return 0;
}

/* CO-RE field relocation helper using clang's preserve_access_index builtin */
#define BPF_CORE_READ(src, field) \
    (__builtin_preserve_access_index((src)->field))

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_ntohl(x) __builtin_bswap32(x)
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#define bpf_htonl(x) (x)
#define bpf_ntohl(x) (x)
#else
#error "Unsupported byte order"
#endif

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;

static long (*bpf_map_update_elem)(void *map, const void *key,
                                   const void *value, __u64 flags) =
    (void *)BPF_FUNC_map_update_elem;

static long (*bpf_map_delete_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_delete_elem;

static long (*bpf_redirect)(__u32 ifindex, __u64 flags) =
    (void *)BPF_FUNC_redirect;

static __u64 (*bpf_ktime_get_ns)(void) =
    (void *)BPF_FUNC_ktime_get_ns;

static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_reserve;

static void (*bpf_ringbuf_submit)(void *data, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_submit;

static long (*bpf_tail_call)(void *ctx, void *prog_array_map, __u32 index) =
    (void *)BPF_FUNC_tail_call;

static long (*bpf_loop)(__u32 nr_loops, void *callback_fn,
                        void *callback_ctx, __u64 flags) =
    (void *)BPF_FUNC_loop;

static __u32 (*bpf_get_smp_processor_id)(void) =
    (void *)BPF_FUNC_get_smp_processor_id;

static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params,
                              int plen, __u32 flags) =
    (void *)BPF_FUNC_fib_lookup;

static long (*bpf_spin_lock)(struct bpf_spin_lock *lock) =
    (void *)BPF_FUNC_spin_lock;

static long (*bpf_spin_unlock)(struct bpf_spin_lock *lock) =
    (void *)BPF_FUNC_spin_unlock;

/* Standard Linux 5.8-5.17+ BPF helpers used by sys process/credential tracing. */
static __u64 (*bpf_get_current_pid_tgid)(void) =
    (void *)BPF_FUNC_get_current_pid_tgid;

static __u64 (*bpf_get_current_uid_gid)(void) =
    (void *)BPF_FUNC_get_current_uid_gid;

static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) =
    (void *)BPF_FUNC_get_current_comm;

static __u64 (*bpf_get_current_cgroup_id)(void) =
    (void *)BPF_FUNC_get_current_cgroup_id;

static __u64 (*bpf_get_current_task)(void) =
    (void *)BPF_FUNC_get_current_task;

static struct task_struct *(*bpf_get_current_task_btf)(void) =
    (void *)BPF_FUNC_get_current_task_btf;

static long (*bpf_probe_read_kernel)(void *dst, __u32 size,
                                     const void *unsafe_ptr) =
    (void *)BPF_FUNC_probe_read_kernel;

static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size,
                                         const void *unsafe_ptr) =
    (void *)BPF_FUNC_probe_read_kernel_str;

static long (*bpf_probe_read_user_str)(void *dst, __u32 size,
                                       const void *unsafe_ptr) =
    (void *)BPF_FUNC_probe_read_user_str;

static long (*bpf_send_signal)(__u32 sig) =
    (void *)BPF_FUNC_send_signal;

#ifndef EPERM
#define EPERM 1
#endif
#ifndef PROT_READ
#define PROT_READ 1
#endif
#ifndef PROT_WRITE
#define PROT_WRITE 2
#endif
#ifndef PROT_EXEC
#define PROT_EXEC 4
#endif
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS 0x20
#endif
#ifndef PF_KTHREAD
#define PF_KTHREAD 0x00200000U
#endif
#ifndef SIGILL
#define SIGILL 4
#endif
#ifndef SIGABRT
#define SIGABRT 6
#endif
#ifndef SIGBUS
#define SIGBUS 7
#endif
#ifndef SIGKILL
#define SIGKILL 9
#endif
#ifndef SIGSEGV
#define SIGSEGV 11
#endif
#ifndef SIGSTOP
#define SIGSTOP 19
#endif
#ifndef SIGSYS
#define SIGSYS 31
#endif

/* CO-RE field read into a caller-provided destination via probe_read_kernel. */
#define BPF_CORE_READ_INTO(dst, src, field) \
    bpf_probe_read_kernel((dst), sizeof(*(dst)), \
        &(__builtin_preserve_access_index((src)->field)))

struct syn_vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

static __always_inline int syn_is_invalid_unicast_ipv4(__be32 addr) {
    __u32 h = bpf_ntohl(addr);
    if (h == 0U || h == 0xFFFFFFFFU)
        return 1;
    if ((h & 0xF0000000U) == 0xE0000000U) /* 224.0.0.0/4 multicast */
        return 1;
    return 0;
}

/* Parse Ethernet + up to 2 optional 802.1Q/802.1ad VLAN tags, returning L3 pointer and proto. */
static __always_inline int syn_parse_eth_l3(void *data, void *data_end,
                                            struct ethhdr **eth_out,
                                            void **l3_out,
                                            __be16 *proto_out) {
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;
    __be16 proto = eth->h_proto;
    void *pos = (void *)(eth + 1);
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
            struct syn_vlan_hdr *vh = pos;
            if ((void *)(vh + 1) > data_end)
                return -1;
            proto = vh->h_vlan_encapsulated_proto;
            pos = (void *)(vh + 1);
        }
    }
    *eth_out = eth;
    *l3_out = pos;
    *proto_out = proto;
    return 0;
}

#endif /* SYN4PS3_BPF_COMPAT_H */
