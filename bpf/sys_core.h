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

/* Stats array indices (18 entries; backing map max_entries = 20). */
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
#define SYS_STAT_MAX                20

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
    __u8 pad[3];
    __u32 pad2;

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
    __u8 pad[7];
    __s8 out[V2_OUT_DIM];
    char comm[SYS_COMM_LEN];
    char path_hint[SYS_PATH_HINT_LEN];
    __u8 reserved[16];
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

/*
 * Saturating unsigned-64 -> signed-8 conversion. Values above 127 saturate at
 * 127; avoids the implementation-defined/UB-adjacent overflow of casting a
 * large unsigned magnitude to a signed type before clamping.
 */
static __always_inline __s8 sys_u64_to_s8(__u64 v) {
    if (v > 127ULL)
        return 127;
    return (__s8)v;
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

    /* Block A: identity / privilege. */
    out[0]  = sys_u64_to_s8(ps->event_count);
    out[1]  = sys_u64_to_s8((__u64)ps->fork_count);
    out[2]  = sys_u64_to_s8((__u64)ps->exec_count);
    out[3]  = sys_u64_to_s8((__u64)ps->setuid_count);
    out[4]  = sys_u64_to_s8((__u64)ps->capable_count);
    out[5]  = sys_u64_to_s8((__u64)ps->start_euid);
    out[6]  = sys_u64_to_s8((__u64)ps->last_euid);
    out[7]  = (ps->start_euid != ps->last_euid) ? 1 : 0;
    out[8]  = sys_u64_to_s8((__u64)sys_popcount64(ps->start_caps));
    out[9]  = sys_u64_to_s8((__u64)sys_popcount64(ps->last_caps));
    out[10] = sys_u64_to_s8((__u64)sys_popcount64(gained_caps));
    out[11] = (flags & SYS_PFLAG_CRED_DRIFT) ? 1 : 0;
    out[12] = (flags & SYS_PFLAG_PARENT_PRIV_JUMP) ? 1 : 0;
    out[13] = sys_u64_to_s8((__u64)ps->syscall_cat_mask);
    out[14] = v2_clamp_s8_s64((__s64)ps->pid_ns_level);
    out[15] = v2_clamp_s8_s64((__s64)trigger_hook);

    /* Block B: memory / injection / kernel / network. */
    out[16] = sys_u64_to_s8((__u64)ps->ewma_severity);
    out[17] = sys_u64_to_s8((__u64)ps->ewma_iat_us);
    out[18] = (flags & SYS_PFLAG_MEMFD_EXEC) ? 1 : 0;
    out[19] = (flags & SYS_PFLAG_TMP_EXEC) ? 1 : 0;
    out[20] = (flags & SYS_PFLAG_DELETED_EXEC) ? 1 : 0;
    out[21] = (flags & SYS_PFLAG_RWX_SEEN) ? 1 : 0;
    out[22] = sys_u64_to_s8((__u64)ps->mprotect_exec_count);
    out[23] = sys_u64_to_s8((__u64)ps->mmap_rwx_count);
    out[24] = sys_u64_to_s8((__u64)ps->rwx_seq_count);
    out[25] = sys_u64_to_s8((__u64)ps->memfd_count);
    out[26] = (flags & SYS_PFLAG_PTRACE_SEEN) ? 1 : 0;
    out[27] = sys_u64_to_s8((__u64)ps->ptrace_count +
                            (__u64)ps->exploit_prim_count);
    out[28] = sys_u64_to_s8((__u64)ps->bpf_kmod_count);
    out[29] = sys_u64_to_s8((__u64)((flags & SYS_PFLAG_KMOD_SEEN) ? 1U : 0U) +
                            (__u64)((flags & SYS_PFLAG_BPF_SEEN) ? 1U : 0U));
    out[30] = sys_u64_to_s8((__u64)((flags & SYS_PFLAG_NS_CHANGE) ? 1U : 0U) +
                            (__u64)((flags & SYS_PFLAG_IN_CONTAINER) ? 1U : 0U));
    out[31] = sys_u64_to_s8((__u64)ps->sensitive_open_count +
                            (__u64)ps->sock_connect_count);

    /* Block C: recent event history. */
    for (int i = 0; i < SYS_HIST_LEN; i++) {
        out[32 + i] = v2_clamp_s8((__s32)ps->recent_ev_types[i]);
        out[48 + i] = v2_clamp_s8((__s32)ps->recent_ev_iats[i]);
    }
}

#endif /* SYN4PS3_SYS_CORE_H */
