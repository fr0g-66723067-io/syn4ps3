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

#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif

#ifndef BPF_ANY
#define BPF_ANY 0
#endif

#ifndef AF_INET
#define AF_INET 2
#endif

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

#endif /* SYN4PS3_BPF_COMPAT_H */
