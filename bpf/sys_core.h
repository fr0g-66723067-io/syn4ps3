/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */
#ifndef SYN4PS3_SYS_CORE_H
#define SYN4PS3_SYS_CORE_H

/*
 * Shared pure-C core for syn4ps3 sys process/credential/exploit tracing.
 * Compiled identically into BPF (bpf/sys_v2.c, via bpf_compat.h) and host C
 * (verify/verify_sys.c under ASan/UBSan).
 */

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#include "v2_core.h"

/* Capacity limits (map sizing contract). */
#define SYS_MAX_MODELS          4
#define SYS_PROC_MAX_ENTRIES    16384
#define SYS_ALLOW_MAX_ENTRIES   1024
#define SYS_ALLOW_COMM_MAX      256
#define SYS_CG_POLICY_MAX_ENTRIES 1024
#define SYS_CG_POLICY_FLAG_ACTIVE (1U << 0)

struct sys_cgroup_policy {
    __u32 policy_mask;
    __u8  enforce_mode;
    __u8  model_id;
    __u8  conf_threshold;
    __u8  flags;
};
_Static_assert(sizeof(struct sys_cgroup_policy) == 8,
               "sys_cgroup_policy must be 8 bytes");

#define SYS_COMM_LEN            16
#define SYS_PATH_HINT_LEN       32
#define SYS_HIST_LEN            16

/* Enforcement modes. */
#define SYS_ENFORCE_AUDIT       0
#define SYS_ENFORCE_LSM         1
#define SYS_ENFORCE_SIGSTOP     2
#define SYS_ENFORCE_SIGKILL     3

/* Control flags. */
#define SYS_FLAG_AUDIT_ALL      (1U << 0)
#define SYS_FLAG_RECORD_FEATURES (1U << 1)
#define SYS_FLAG_FAST_FILTER    (1U << 4)

/* Hook IDs (1..16). */
#define SYS_HOOK_FORK           1
#define SYS_HOOK_EXEC           2
#define SYS_HOOK_EXIT           3
#define SYS_HOOK_SIGNAL         4
#define SYS_HOOK_COMMIT_CREDS   5
#define SYS_HOOK_MPROTECT       6
#define SYS_HOOK_MMAP           7
#define SYS_HOOK_MEMFD          8
#define SYS_HOOK_PTRACE         9
#define SYS_HOOK_SETUID         10
#define SYS_HOOK_NS             11
#define SYS_HOOK_BPF            12
#define SYS_HOOK_KMOD           13
#define SYS_HOOK_FILE_OPEN      14
#define SYS_HOOK_SOCK_CONNECT   15
#define SYS_HOOK_EXPLOIT_PRIM   16

/* Decision actions. */
#define SYS_ACT_AUDIT_ALLOW     1
#define SYS_ACT_AUDIT_ALERT     2
#define SYS_ACT_LSM_DENY        3
#define SYS_ACT_SIG_STOP        4
#define SYS_ACT_SIG_KILL        5

/* Per-process state flags (bits 0..11). */
#define SYS_PFLAG_MEMFD_EXEC         (1U << 0)
#define SYS_PFLAG_TMP_EXEC           (1U << 1)
#define SYS_PFLAG_DELETED_EXEC       (1U << 2)
#define SYS_PFLAG_RWX_SEEN           (1U << 3)
#define SYS_PFLAG_PTRACE_SEEN        (1U << 4)
#define SYS_PFLAG_KMOD_SEEN          (1U << 5)
#define SYS_PFLAG_BPF_SEEN           (1U << 6)
#define SYS_PFLAG_CRED_DRIFT         (1U << 7)
#define SYS_PFLAG_SENSITIVE_OPEN     (1U << 8)
#define SYS_PFLAG_NS_CHANGE          (1U << 9)
#define SYS_PFLAG_IN_CONTAINER       (1U << 10)
#define SYS_PFLAG_PARENT_PRIV_JUMP   (1U << 11)
#define SYS_PFLAG_XDP_PEER_TAINT     (1U << 12)
#define SYS_PFLAG_SHELL_FROM_SVC     (1U << 13)

/* Normalized peer address key (IPv4 as ::ffff:a.b.c.d, IPv6 raw 16 bytes). */
struct sys_peer_key {
    __u8 addr[16];
};

_Static_assert(sizeof(struct sys_peer_key) == 16,
               "sys_peer_key must be 16 bytes");

struct sys_suspect_peer {
    __u64 expires_ns;
    __u32 score;
    __u32 hits;
};

_Static_assert(sizeof(struct sys_suspect_peer) == 16,
               "sys_suspect_peer must be 16 bytes");

/* Executable binary identity key: userspace stat(2) (dev, ino). */
struct sys_inode_key {
    __u64 dev;
    __u64 ino;
};

_Static_assert(sizeof(struct sys_inode_key) == 16,
               "sys_inode_key must be 16 bytes");

/* Stats array indices (22 entries; backing map max_entries = 22). */
#define SYS_STAT_EVENTS_TOTAL       0
#define SYS_STAT_EVAL_COUNT         1
#define SYS_STAT_ALERT_COUNT        2
#define SYS_STAT_LSM_DENY           3
#define SYS_STAT_SIG_STOP           4
#define SYS_STAT_SIG_KILL           5
#define SYS_STAT_ALLOWLIST_SKIP     6
#define SYS_STAT_REENTRANT_SKIP     7
#define SYS_STAT_RING_EMIT          8
#define SYS_STAT_RING_DROP          9
#define SYS_STAT_SAMPLE_EMIT        10
#define SYS_STAT_SAMPLE_DROP        11
#define SYS_STAT_CRED_DRIFT_HITS    12
#define SYS_STAT_MEM_ANOM_HITS      13
#define SYS_STAT_PROC_INSERT        14
#define SYS_STAT_PROC_EXIT          15
#define SYS_STAT_SCOPE_BYPASS       16
#define SYS_STAT_ERR                17
#define SYS_STAT_INODE_ALLOW_SKIP   18
#define SYS_STAT_CGROUP_TAINT       19
#define SYS_STAT_FAST_FILTER_SKIP   20
#define SYS_STAT_XDP_PEER_TAINT     21
#define SYS_STAT_MAX                22

struct sys_ctrl {
    __u32 active_slot;
    __u32 policy_mask;
    __u32 self_tgid;
    __u32 flags;
    __u64 scope_cgroup_id;
    __u8 enforce_mode;
    __u8 eval_stride;
    __u8 conf_threshold;
    __u8 active_model_id;
    __u8 pad[4];
};

_Static_assert(sizeof(struct sys_ctrl) == 32, "sys_ctrl must be 32 bytes");

struct sys_proc_state {
    __u64 start_ns;
    __u64 last_event_ns;
    __u64 cgroup_id;
    __u64 start_caps;
    __u64 last_caps;
    __u64 event_count;

    __u32 tgid;
    __u32 ppid;
    __u32 start_euid;
    __u32 last_euid;
    __u32 ewma_iat_us;
    __u32 ewma_severity;
    __u32 flags;
    __u32 syscall_cat_mask;

    __u32 exec_count;
    __u32 fork_count;
    __u32 setuid_count;
    __u32 capable_count;
    __u32 ns_count;
    __u32 sigsegv_count;
    __u32 sigabort_count;
    __u32 mprotect_exec_count;

    __u32 mmap_rwx_count;
    __u32 memfd_count;
    __u32 ptrace_count;
    __u32 exploit_prim_count;
    __u32 sensitive_open_count;
    __u32 bpf_kmod_count;
    __u32 sock_connect_count;
    __u32 crash_respawn_count;

    __u32 rwx_seq_count;
    __u8 pid_ns_level;
    __u8 last_pred;
    __u8 last_conf;
    __u8 last_verdict;
    __u8 hist_idx;
    __u8 eval_skip_streak;
    __u8 pad[2];
    __u32 last_eval_risk_sig;

    char comm[SYS_COMM_LEN];
    __s8 recent_ev_types[SYS_HIST_LEN];
    __s8 recent_ev_iats[SYS_HIST_LEN];
};

_Static_assert(sizeof(struct sys_proc_state) == 208,
               "sys_proc_state must be 208 bytes");

struct sys_event {
    __u64 ts_ns;
    __u64 cgroup_id;
    __u32 tgid;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 euid;
    __u32 peer_ip4;
    __u16 peer_port;
    __u8 hook_id;
    __u8 action;
    __u8 model_id;
    __u8 active_slot;
    __u8 pred;
    __u8 conf;
    __u8 enforce_applied;
    __u8 peer_family;
    __u8 pad[6];
    __s8 out[V2_OUT_DIM];
    char comm[SYS_COMM_LEN];
    char path_hint[SYS_PATH_HINT_LEN];
    __u8 peer_ip6[16];
};

_Static_assert(sizeof(struct sys_event) == 128, "sys_event must be 128 bytes");

struct sys_sample_event {
    __u64 ts_ns;
    __u64 cgroup_id;
    __u32 tgid;
    __u32 uid;
    __u32 euid;
    __u8 hook_id;
    __u8 pred;
    __u8 conf;
    __u8 pad;
    char comm[SYS_COMM_LEN];
    __s8 features[V2_IN_DIM];
    __u8 reserved[16];
};

_Static_assert(sizeof(struct sys_sample_event) == 128,
               "sys_sample_event must be 128 bytes");

/* SWAR 64-bit population count (no compiler intrinsics / libcalls in BPF). */
static __always_inline __u32 sys_popcount64(__u64 x) {
    x = x - ((x >> 1) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (__u32)((x * 0x0101010101010101ULL) >> 56);
}

/* Saturating, centered unsigned-counter scaler: clamp to [-128, 127]. */
static __always_inline __s8 sys_scale_u32(__u32 v, __u32 shift, __s64 bias) {
    __u64 cap = (__u64)v;
    if (cap > 1024ULL)
        cap = 1024ULL;
    return v2_clamp_s8_s64(((__s64)(cap << shift)) + bias);
}

/* Coarse log2-style counter bucket used by the fast pre-filter signature. */
static __always_inline __u32 sys_u32_bucket(__u32 v) {
    if (v == 0U)
        return 0U;
    if (v == 1U)
        return 1U;
    if (v < 4U)
        return 2U;
    if (v < 8U)
        return 3U;
    if (v < 16U)
        return 4U;
    return 5U;
}

static __always_inline __u32 sys_risk_mix(__u32 h, __u32 v) {
    h ^= v;
    h *= 16777619U;
    h ^= h >> 13;
    return h;
}

static __always_inline __u32 sys_risk_sig_part1(
    const struct sys_proc_state *ps, __u32 h) {
    h = sys_risk_mix(h, ps->flags);
    h = sys_risk_mix(h, (ps->last_euid != ps->start_euid) ? 1U : 0U);
    h = sys_risk_mix(h, (ps->last_caps != ps->start_caps) ? 1U : 0U);
    h = sys_risk_mix(h, sys_u32_bucket(ps->setuid_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->ns_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->sigsegv_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->sigabort_count));
    return h;
}

static __always_inline __u32 sys_risk_sig_part2(
    const struct sys_proc_state *ps, __u32 h) {
    h = sys_risk_mix(h, sys_u32_bucket(ps->mprotect_exec_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->mmap_rwx_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->memfd_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->ptrace_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->exploit_prim_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->sensitive_open_count));
    return h;
}

static __always_inline __u32 sys_risk_sig_part3(
    const struct sys_proc_state *ps, __u32 h) {
    h = sys_risk_mix(h, sys_u32_bucket(ps->bpf_kmod_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->crash_respawn_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->rwx_seq_count));
    h = sys_risk_mix(h, sys_u32_bucket(ps->sock_connect_count));
    h = sys_risk_mix(h, (ps->ewma_severity >= 128U) ? 1U : 0U);
    return h;
}

/* Coarse risk-state signature: 0 means never evaluated, so always OR 1. */
static __always_inline __u32 sys_proc_risk_sig(const struct sys_proc_state *ps) {
    __u32 h = 2166136261U;
    h = sys_risk_sig_part1(ps, h);
    h = sys_risk_sig_part2(ps, h);
    h = sys_risk_sig_part3(ps, h);
    return h | 1U;
}

/*
 * Map per-process state into the 64-wide int8 feature vector consumed by the
 * v2 MLP.
 *   Block A [0..15]  : identity / privilege / control signals
 *   Block B [16..31] : memory, injection, kernel and network signals
 *   Block C [32..47] : recent_ev_types history
 *   Block C [48..63] : recent_ev_iats history
 * All arithmetic is 64-bit and saturating into [-128, 127].
 */
static __always_inline void sys_proc_to_features(const struct sys_proc_state *ps,
                                                 __u8 trigger_hook,
                                                 __s8 out[V2_IN_DIM]) {
    __u64 flags = (__u64)ps->flags;
    __u64 gained_caps = ps->last_caps & ~ps->start_caps;

    /* Block A: identity / privilege / control. */
    out[0]  = (ps->start_euid != 0U && ps->last_euid == 0U) ? 120 :
              ((ps->start_euid != ps->last_euid) ? 70 : -40);
    out[1]  = (flags & SYS_PFLAG_CRED_DRIFT) ? 120 : -40;
    out[2]  = sys_scale_u32(sys_popcount64(gained_caps), 4, -40);
    out[3]  = sys_scale_u32(ps->setuid_count, 4, -40);
    out[4]  = sys_scale_u32(ps->capable_count, 3, -40);
    out[5]  = sys_scale_u32(ps->ns_count, 4, -40);
    out[6]  = (ps->pid_ns_level > 0U || (flags & SYS_PFLAG_IN_CONTAINER)) ? 90 : -40;
    out[7]  = (flags & SYS_PFLAG_PARENT_PRIV_JUMP) ? 110 : -40;
    out[8]  = sys_scale_u32(ps->exec_count, 3, -40);
    out[9]  = sys_scale_u32(ps->fork_count, 2, -40);
    out[10] = v2_clamp_s8_s64(100LL - (__s64)(ps->ewma_iat_us >> 6));
    out[11] = sys_scale_u32(sys_popcount64(ps->last_caps), 2, -40);
    out[12] = v2_clamp_s8_s64(((__s64)trigger_hook << 3) - 64LL);
    out[13] = v2_clamp_s8_s64(((flags & SYS_PFLAG_MEMFD_EXEC) ? 60LL : 0LL) +
                              ((flags & SYS_PFLAG_TMP_EXEC) ? 40LL : 0LL) +
                              ((flags & SYS_PFLAG_DELETED_EXEC) ? 60LL : 0LL) - 40LL);
    out[14] = v2_clamp_s8_s64(((flags & SYS_PFLAG_PTRACE_SEEN) ? 40LL : 0LL) +
                              ((flags & SYS_PFLAG_KMOD_SEEN) ? 60LL : 0LL) +
                              ((flags & SYS_PFLAG_BPF_SEEN) ? 60LL : 0LL) +
                              ((flags & SYS_PFLAG_NS_CHANGE) ? 40LL : 0LL) - 40LL);
    out[15] = v2_clamp_s8_s64(((__s64)((ps->event_count > 1024ULL ? 1024ULL
                                                             : ps->event_count) >> 1)) - 40LL);

    /* Block B: memory / injection / kernel / network. */
    out[16] = sys_scale_u32(ps->sigsegv_count, 5, -40);
    out[17] = sys_scale_u32(ps->sigabort_count, 5, -40);
    out[18] = sys_scale_u32(ps->mprotect_exec_count, 4, -40);
    out[19] = sys_scale_u32(ps->mmap_rwx_count, 4, -40);
    out[20] = sys_scale_u32(ps->memfd_count, 5, -40);
    out[21] = (flags & SYS_PFLAG_RWX_SEEN) ? 100 : -40;
    out[22] = sys_scale_u32(ps->ptrace_count, 5, -40);
    out[23] = sys_scale_u32(ps->exploit_prim_count, 5, -40);
    out[24] = sys_scale_u32(ps->rwx_seq_count, 5, -40);
    out[25] = sys_scale_u32(ps->crash_respawn_count, 5, -40);
    out[26] = sys_scale_u32(ps->sensitive_open_count, 5, -40);
    out[27] = sys_scale_u32(ps->bpf_kmod_count, 5, -40);
    out[28] = sys_scale_u32(ps->sock_connect_count, 4, -40);
    out[29] = ((ps->sock_connect_count > 0U) &&
               (ps->sensitive_open_count > 0U || ps->memfd_count > 0U ||
                (flags & (SYS_PFLAG_RWX_SEEN | SYS_PFLAG_CRED_DRIFT |
                          SYS_PFLAG_MEMFD_EXEC | SYS_PFLAG_SENSITIVE_OPEN))))
                  ? 120 : -40;
    if (flags & SYS_PFLAG_XDP_PEER_TAINT)
        out[29] = 120;
    if (flags & SYS_PFLAG_SHELL_FROM_SVC)
        out[29] = 120;
    out[30] = sys_scale_u32(sys_popcount64((__u64)ps->syscall_cat_mask), 4, -40);
    out[31] = v2_clamp_s8_s64((__s64)(ps->ewma_severity > 1024U ? 1024U
                                                                    : ps->ewma_severity) - 40LL);

    /* Block C: recent event history. */
    for (int i = 0; i < SYS_HIST_LEN; i++) {
        out[32 + i] = v2_clamp_s8((__s32)ps->recent_ev_types[i]);
        out[48 + i] = v2_clamp_s8((__s32)ps->recent_ev_iats[i]);
    }
}

#endif /* SYN4PS3_SYS_CORE_H */
