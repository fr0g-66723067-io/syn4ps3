//go:build ignore
/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */

#include "bpf_compat.h"
#include "v2_core.h"
#include "sys_core.h"

/* CO-RE field read via probe_read_kernel (handles RCU-protected ptrs in
 * tracepoints and fentry/LSM alike). */
#define SYS_CORE_READ_INTO(dst, src, field) \
    bpf_probe_read_kernel((dst), sizeof(*(dst)), \
        __builtin_preserve_access_index(&(src)->field))

char _license[] SEC("license") = "Dual BSD/GPL";

#ifndef VM_WRITE
#define VM_WRITE 0x00000002UL
#endif
#ifndef VM_EXEC
#define VM_EXEC 0x00000004UL
#endif

/* -------------------------------------------------------------------------
 * Minimal BPF_PROG-style trampoline macro for fentry/LSM programs.
 * The kernel passes a u64 array of arguments; each element is cast to the
 * typed parameter declared in the program signature.
 * ------------------------------------------------------------------------- */
#define SYS_NARG_( _1,_2,_3,_4,_5,_6,_7,_8,_9,_a,_b,_c,N,...) N
#define SYS_NARG(args...) \
    SYS_NARG_(args, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
#define SYS_APPLY(fn, n) SYS_APPLY_(fn, n)
#define SYS_APPLY_(fn, n) fn##n
#define SYS_CTX_CAST0() ctx
#define SYS_CTX_CAST1(x) SYS_CTX_CAST0(), (void *)ctx[0]
#define SYS_CTX_CAST2(x, args...) SYS_CTX_CAST1(args), (void *)ctx[1]
#define SYS_CTX_CAST3(x, args...) SYS_CTX_CAST2(args), (void *)ctx[2]
#define SYS_CTX_CAST4(x, args...) SYS_CTX_CAST3(args), (void *)ctx[3]
#define SYS_CTX_CAST5(x, args...) SYS_CTX_CAST4(args), (void *)ctx[4]
#define SYS_CTX_CAST6(x, args...) SYS_CTX_CAST5(args), (void *)ctx[5]
#define SYS_CTX_CAST(args...) SYS_APPLY(SYS_CTX_CAST, SYS_NARG(args))(args)

#define SYS_BPF_PROG(name, args...) \
    name(unsigned long long *ctx); \
    static __attribute__((always_inline)) typeof(name(0)) \
    ____##name(unsigned long long *ctx, ##args); \
    typeof(name(0)) name(unsigned long long *ctx) \
    { \
        _Pragma("GCC diagnostic push") \
        _Pragma("GCC diagnostic ignored \"-Wint-conversion\"") \
        return ____##name(SYS_CTX_CAST(args)); \
        _Pragma("GCC diagnostic pop") \
    } \
    static __attribute__((always_inline)) typeof(name(0)) \
    ____##name(unsigned long long *ctx, ##args)

/* -------------------------------------------------------------------------
 * Per-CPU scratchpad (keeps event path hints off the BPF stack).
 * ------------------------------------------------------------------------- */
struct sys_comm_key {
    char comm[SYS_COMM_LEN];
};

struct sys_cgroup_state {
    __u64 last_ns;
    __u32 anom_score;
    __u32 crash_count;
    __u32 priv_count;
    __u32 rwx_count;
};

struct sys_scratch {
    __u32 in_eval;
    __s8 inputs[V2_IN_DIM];
    __s8 h1[V2_H1_DIM];
    __s8 h2[V2_H2_DIM];
    __s8 out[V2_OUT_DIM];
    char path_hint[SYS_PATH_HINT_LEN];
    char parent_name[SYS_PATH_HINT_LEN];
    __u8 peer_family;
    __u8 peer_ip6[16];
    struct sys_inode_key tmp_inode;
    struct sys_comm_key tmp_comm;
    struct sys_cgroup_state tmp_cg;
    struct sys_peer_key tmp_peer;
    __u32 eff_policy_mask;
    __u8 eff_enforce_mode;
    __u8 eff_conf_threshold;
    __u8 eff_model_id;
    __u8 eff_policy_active;
    struct sys_proc_state init_proc;
};

/* -------------------------------------------------------------------------
 * Maps
 * ------------------------------------------------------------------------- */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SYS_MAX_MODELS * 2);
    __type(key, __u32);
    __type(value, struct v2_model);
} sys_model_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SYS_MAX_MODELS);
    __type(key, __u32);
    __type(value, struct sys_ctrl);
} sys_ctrl_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct v2_luts);
} sys_lut_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sys_scratch);
} sys_scratch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, SYS_PROC_MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct sys_proc_state);
} sys_proc_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SYS_ALLOW_MAX_ENTRIES);
    __type(key, __u32);
    __type(value, __u8);
} sys_allow_pid_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SYS_ALLOW_MAX_ENTRIES);
    __type(key, __u64);
    __type(value, __u8);
} sys_allow_cgroup_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SYS_ALLOW_COMM_MAX);
    __type(key, struct sys_comm_key);
    __type(value, __u8);
} sys_allow_comm_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SYS_ALLOW_MAX_ENTRIES);
    __type(key, struct sys_inode_key);
    __type(value, __u8);
} sys_allow_inode_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct sys_cgroup_state);
} sys_cgroup_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct sys_peer_key);
    __type(value, struct sys_suspect_peer);
} sys_suspect_peer_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SYS_CG_POLICY_MAX_ENTRIES);
    __type(key, __u64);
    __type(value, struct sys_cgroup_policy);
} sys_cg_policy_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, SYS_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} sys_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} sys_events_rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} sys_samples_rb SEC(".maps");

/* -------------------------------------------------------------------------
 * Common helpers
 * ------------------------------------------------------------------------- */
static __always_inline int sys_lsm_ret(int ret) {
    if (ret < -4095 || ret >= 0)
        return -EPERM;
    return ret;
}

static __always_inline void sys_inc_stat(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&sys_stats_map, &idx);
    if (cnt)
        (*cnt)++;
}

static __always_inline struct sys_scratch *sys_scratch(void) {
    __u32 zero = 0;
    return bpf_map_lookup_elem(&sys_scratch_map, &zero);
}

/* Resolve effective per-cgroup policy (falling back to global ctrl). */
static __attribute__((noinline)) void
sys_resolve_policy(struct sys_proc_state *ps, struct sys_ctrl *ctrl,
                   struct sys_scratch *sc) {
    sc->eff_policy_mask = ctrl->policy_mask;
    sc->eff_enforce_mode = ctrl->enforce_mode;
    sc->eff_conf_threshold = ctrl->conf_threshold;
    sc->eff_model_id = (__u8)(ctrl->active_model_id & (SYS_MAX_MODELS - 1));
    sc->eff_policy_active = 0;
    __u64 cg = ps->cgroup_id;
    struct sys_cgroup_policy *cgp =
        bpf_map_lookup_elem(&sys_cg_policy_map, &cg);
    if (cgp && (cgp->flags & SYS_CG_POLICY_FLAG_ACTIVE)) {
        sc->eff_policy_mask = cgp->policy_mask;
        sc->eff_enforce_mode = cgp->enforce_mode;
        sc->eff_conf_threshold = cgp->conf_threshold;
        sc->eff_model_id = (__u8)(cgp->model_id & (SYS_MAX_MODELS - 1));
        sc->eff_policy_active = 1;
    }
}

static __attribute__((noinline)) void
sys_check_suspect_peer(struct sys_proc_state *ps, struct sys_scratch *sc) {
    struct sys_suspect_peer *sp =
        bpf_map_lookup_elem(&sys_suspect_peer_map, &sc->tmp_peer);
    if (!sp)
        return;
    __u64 now = bpf_ktime_get_ns();
    if (sp->expires_ns != 0ULL && now > sp->expires_ns)
        return;
    ps->flags |= SYS_PFLAG_XDP_PEER_TAINT;
    sp->hits++;
    sys_inc_stat(SYS_STAT_XDP_PEER_TAINT);
}

static __attribute__((noinline)) int
sys_fast_filter_skip(struct sys_ctrl *ctrl, struct sys_proc_state *ps,
                     __u32 hook_id) {
    if (hook_id != SYS_HOOK_MPROTECT && hook_id != SYS_HOOK_MMAP &&
        hook_id != SYS_HOOK_FILE_OPEN && hook_id != SYS_HOOK_SOCK_CONNECT)
        return 0;
    if (!(ctrl->flags & SYS_FLAG_FAST_FILTER))
        return 0;
    if (ctrl->flags & (SYS_FLAG_AUDIT_ALL | SYS_FLAG_RECORD_FEATURES))
        return 0;
    if (ps->last_pred != 0U || ps->last_eval_risk_sig == 0U)
        return 0;
    __u32 sig = sys_proc_risk_sig(ps);
    if (sig != ps->last_eval_risk_sig || ps->eval_skip_streak >= 15U)
        return 0;
    ps->eval_skip_streak++;
    sys_inc_stat(SYS_STAT_FAST_FILTER_SKIP);
    return 1;
}

static __attribute__((noinline)) __u32
sys_risk_sig_1(const struct sys_proc_state *ps) {
    return sys_risk_sig_part1(ps, 2166136261U);
}

static __attribute__((noinline)) __u32
sys_risk_sig_2(const struct sys_proc_state *ps, __u32 h) {
    return sys_risk_sig_part2(ps, h);
}

static __attribute__((noinline)) __u32
sys_risk_sig_3(const struct sys_proc_state *ps, __u32 h) {
    return sys_risk_sig_part3(ps, h);
}

static __attribute__((noinline)) void
sys_update_risk_sig(struct sys_proc_state *ps) {
    __u32 h = sys_risk_sig_1(ps);
    h = sys_risk_sig_2(ps, h);
    h = sys_risk_sig_3(ps, h);
    ps->last_eval_risk_sig = h | 1U;
}

static __always_inline const struct cred *sys_current_cred(void) {
    struct task_struct *t = bpf_get_current_task_btf();
    if (!t)
        return 0;
    const struct cred *c = 0;
    SYS_CORE_READ_INTO(&c, t, cred);
    return c;
}

static __always_inline __u32 sys_cred_euid(const struct cred *c) {
    if (!c)
        return 0;
    __u32 euid = 0;
    SYS_CORE_READ_INTO(&euid, c, euid.val);
    return euid;
}

/*
 * kernel_cap_t has been `struct { u64 val; }` since Linux 6.3 (vmlinux.h
 * here matches that shape). Older kernels (5.17-6.2) exposed `u32 cap[2]`;
 * use a CO-RE field-existence check to pick the right layout.
 */
struct sys_kernel_cap_legacy___old {
    __u32 cap[2];
};

static __always_inline __u64 sys_cred_caps(const struct cred *c) {
    if (!c)
        return 0;
    if (__builtin_preserve_field_info(c->cap_effective.val, 2)) {
        __u64 val = 0;
        SYS_CORE_READ_INTO(&val, c, cap_effective.val);
        return val;
    }
    struct sys_kernel_cap_legacy___old cap = {};
    bpf_probe_read_kernel(
        &cap, sizeof(cap),
        __builtin_preserve_access_index(&c->cap_effective));
    return ((__u64)cap.cap[1] << 32) | cap.cap[0];
}

/*
 * Resolve the current task's executable identity as userspace stat(2)
 * (st_dev, st_ino), matching sys_allow_inode_map keys.
 */
static __always_inline int sys_current_exe_inode(struct sys_inode_key *out) {
    struct task_struct *t = bpf_get_current_task_btf();
    if (!t)
        return 0;
    struct mm_struct *mm = 0;
    SYS_CORE_READ_INTO(&mm, t, mm);
    if (!mm)
        return 0;
    struct file *exe = 0;
    SYS_CORE_READ_INTO(&exe, mm, exe_file);
    if (!exe)
        return 0;
    struct inode *inode = 0;
    SYS_CORE_READ_INTO(&inode, exe, f_inode);
    if (!inode)
        return 0;
    struct super_block *sb = 0;
    SYS_CORE_READ_INTO(&sb, inode, i_sb);
    if (!sb)
        return 0;
    dev_t kdev = 0;
    SYS_CORE_READ_INTO(&kdev, sb, s_dev);
    __u64 ino = 0;
    SYS_CORE_READ_INTO(&ino, inode, i_ino);

    __u32 kmajor = (__u32)(((__u64)kdev >> 20) & 0xFFFULL);
    __u32 kminor = (__u32)((__u64)kdev & 0xFFFFFULL);
    __u64 udev = (((__u64)(kmajor & 0xFFFU)) << 8) |
                 (__u64)(kminor & 0xFFU) |
                 (((__u64)(kminor & 0xFFF00U)) << 12);
    out->dev = udev;
    out->ino = ino;
    return 1;
}

static __always_inline __u32 sys_current_ppid(void) {
    struct task_struct *t = bpf_get_current_task_btf();
    if (!t)
        return 0;
    struct task_struct *p = 0;
    SYS_CORE_READ_INTO(&p, t, real_parent);
    if (!p)
        return 0;
    __u32 tgid = 0;
    SYS_CORE_READ_INTO(&tgid, p, tgid);
    return tgid;
}

static __always_inline struct sys_proc_state *sys_current_proc(void) {
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);
    if (tgid == 0)
        return 0;
    struct sys_proc_state *ps = bpf_map_lookup_elem(&sys_proc_map, &tgid);
    if (ps)
        return ps;

    struct sys_scratch *sc = sys_scratch();
    if (!sc) {
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    __builtin_memset(&sc->init_proc, 0, sizeof(sc->init_proc));

    __u64 now = bpf_ktime_get_ns();
    const struct cred *cred = sys_current_cred();
    __u32 euid = sys_cred_euid(cred);
    __u64 caps = sys_cred_caps(cred);
    __u32 ppid = sys_current_ppid();

    struct sys_proc_state *init = &sc->init_proc;
    init->start_ns = now;
    init->last_event_ns = now;
    init->cgroup_id = bpf_get_current_cgroup_id();
    init->start_caps = caps;
    init->last_caps = caps;
    init->tgid = tgid;
    init->ppid = ppid;
    init->start_euid = euid;
    init->last_euid = euid;
    bpf_get_current_comm(&init->comm, SYS_COMM_LEN);

    if (ppid != 0U) {
        struct sys_proc_state *parent =
            bpf_map_lookup_elem(&sys_proc_map, &ppid);
        if (parent) {
            init->crash_respawn_count = parent->crash_respawn_count;
            if ((parent->sigsegv_count + parent->sigabort_count) > 0U)
                init->crash_respawn_count = parent->crash_respawn_count + 1U;
            init->pid_ns_level = parent->pid_ns_level;
            /* Cross-process lineage: inherit critical anomaly flags. */
            init->flags |= parent->flags &
                (SYS_PFLAG_RWX_SEEN | SYS_PFLAG_CRED_DRIFT |
                 SYS_PFLAG_MEMFD_EXEC | SYS_PFLAG_SENSITIVE_OPEN |
                 SYS_PFLAG_PTRACE_SEEN | SYS_PFLAG_IN_CONTAINER);
            init->ewma_severity = parent->ewma_severity >> 1;
            if ((parent->start_euid != 0U && parent->last_euid == 0U) ||
                (parent->flags & SYS_PFLAG_CRED_DRIFT))
                init->flags |= SYS_PFLAG_PARENT_PRIV_JUMP;
        }
    }

    struct sys_cgroup_state *cgs =
        bpf_map_lookup_elem(&sys_cgroup_map, &init->cgroup_id);
    if (cgs && now >= cgs->last_ns &&
        (now - cgs->last_ns) < 10000000000ULL && cgs->anom_score > 0U) {
        __u32 boosted = init->ewma_severity + (cgs->anom_score >> 1);
        init->ewma_severity = boosted > 255U ? 255U : boosted;
        sys_inc_stat(SYS_STAT_CGROUP_TAINT);
    }

    if (bpf_map_update_elem(&sys_proc_map, &tgid, init, BPF_NOEXIST) < 0) {
        ps = bpf_map_lookup_elem(&sys_proc_map, &tgid);
        if (ps)
            return ps;
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    sys_inc_stat(SYS_STAT_PROC_INSERT);
    return bpf_map_lookup_elem(&sys_proc_map, &tgid);
}

static __always_inline void sys_touch_proc(struct sys_proc_state *ps, __u8 hook_id) {
    ps->cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&ps->comm, SYS_COMM_LEN);
    __u64 now = bpf_ktime_get_ns();
    __u64 iat_us = 0;
    if (ps->event_count > 0ULL && now > ps->last_event_ns)
        iat_us = (now - ps->last_event_ns) / 1000ULL;

    ps->event_count++;
    __u32 iat32 = (iat_us > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (__u32)iat_us;
    if (ps->ewma_iat_us == 0U)
        ps->ewma_iat_us = iat32;
    else
        ps->ewma_iat_us =
            (__u32)(((__u64)ps->ewma_iat_us * 7ULL + (__u64)iat32) >> 3);

    __u32 sev = (__u32)(sys_popcount64((__u64)ps->flags) << 4);
    sev += (__u32)hook_id * 2U;
    if (sev > 255U)
        sev = 255U;
    ps->ewma_severity =
        (__u32)(((__u64)ps->ewma_severity * 7ULL + (__u64)sev) >> 3);

    __u32 idx = (__u32)(ps->hist_idx & (SYS_HIST_LEN - 1));
    ps->recent_ev_types[idx] = (__s8)hook_id;
    __u64 cap = (iat_us > 32768ULL) ? 32768ULL : iat_us;
    ps->recent_ev_iats[idx] = v2_clamp_s8_s64(127LL - (__s64)(cap >> 8));
    ps->hist_idx++;
    ps->last_event_ns = now;
    sys_inc_stat(SYS_STAT_EVENTS_TOTAL);
}

static __always_inline void sys_sync_cred(struct sys_proc_state *ps, __u32 euid,
                                          __u64 caps, int expected_change) {
    int drift = 0;
    if (ps->start_euid != 0U && euid == 0U)
        drift = 1;
    else if (!expected_change && ps->event_count > 1ULL &&
             euid != ps->last_euid)
        drift = 1;
    if (drift && !(ps->flags & SYS_PFLAG_CRED_DRIFT)) {
        ps->flags |= SYS_PFLAG_CRED_DRIFT;
        sys_inc_stat(SYS_STAT_CRED_DRIFT_HITS);
    }
    ps->last_euid = euid;
    ps->last_caps = caps;
}

static __always_inline struct sys_proc_state *sys_begin_tp(__u8 hook_id) {
    struct sys_proc_state *ps = sys_current_proc();
    if (!ps) {
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    sys_touch_proc(ps, hook_id);
    const struct cred *cred = sys_current_cred();
    sys_sync_cred(ps, sys_cred_euid(cred), sys_cred_caps(cred), 0);
    return ps;
}

static __attribute__((noinline)) int
sys_check_exempt_sc(struct sys_ctrl *ctrl, struct sys_proc_state *ps,
                    struct sys_scratch *sc) {
    struct task_struct *task = bpf_get_current_task_btf();
    __u32 task_flags = 0;
    if (task)
        SYS_CORE_READ_INTO(&task_flags, task, flags);
    if (task_flags & PF_KTHREAD)
        return 1;
    __u32 tgid = ps->tgid;
    if (tgid <= 1U)
        return 1;
    if (ctrl && tgid == ctrl->self_tgid)
        return 1;

    struct sys_inode_key *ik = &sc->tmp_inode;
    ik->dev = 0;
    ik->ino = 0;
    if (sys_current_exe_inode(ik)) {
        __u8 *iv = bpf_map_lookup_elem(&sys_allow_inode_map, ik);
        if (iv && *iv != 0) {
            sys_inc_stat(SYS_STAT_INODE_ALLOW_SKIP);
            return 1;
        }
    }

    __u8 *v = bpf_map_lookup_elem(&sys_allow_pid_map, &tgid);
    if (v && *v != 0)
        return 1;
    __u64 cgroup_id = ps->cgroup_id;
    v = bpf_map_lookup_elem(&sys_allow_cgroup_map, &cgroup_id);
    if (v && *v != 0)
        return 1;

    struct sys_comm_key *ck = &sc->tmp_comm;
#pragma unroll
    for (int i = 0; i < SYS_COMM_LEN; i++)
        ck->comm[i] = ps->comm[i];
    v = bpf_map_lookup_elem(&sys_allow_comm_map, ck);
    if (v && *v != 0)
        return 1;
    return 0;
}

static __always_inline void sys_clear_path_hint(void) {
    struct sys_scratch *sc = sys_scratch();
    if (sc)
        sc->path_hint[0] = 0;
}

static __always_inline __u32 sys_classify_path(const char *p) {
    __u32 flags = 0;
    if (p[0] == '/' && p[1] == 't' && p[2] == 'm' && p[3] == 'p' &&
        p[4] == '/')
        flags |= SYS_PFLAG_TMP_EXEC;
    if (p[0] == '/' && p[1] == 'd' && p[2] == 'e' && p[3] == 'v' &&
        p[4] == '/' && p[5] == 's' && p[6] == 'h' && p[7] == 'm' &&
        p[8] == '/')
        flags |= SYS_PFLAG_TMP_EXEC;
    if (p[0] == 'm' && p[1] == 'e' && p[2] == 'm' && p[3] == 'f' &&
        p[4] == 'd' && p[5] == ':')
        flags |= SYS_PFLAG_MEMFD_EXEC;
#pragma unroll
    for (int i = 0; i < SYS_PATH_HINT_LEN - 10; i++) {
        if (p[i] == ' ' && p[i + 1] == '(' && p[i + 2] == 'd' &&
            p[i + 3] == 'e' && p[i + 4] == 'l' && p[i + 5] == 'e' &&
            p[i + 6] == 't' && p[i + 7] == 'e' && p[i + 8] == 'd' &&
            p[i + 9] == ')')
            flags |= SYS_PFLAG_DELETED_EXEC;
    }
    return flags;
}

static __always_inline int sys_path_is_sensitive(const char *p,
                                                 const char *n) {
    int parent_etc = (p[0] == 'e' && p[1] == 't' && p[2] == 'c' &&
                      p[3] == '\0');
    int parent_proc = (p[0] == 'p' && p[1] == 'r' && p[2] == 'o' &&
                       p[3] == 'c' && p[4] == '\0');
    int parent_dev = (p[0] == 'd' && p[1] == 'e' && p[2] == 'v' &&
                      p[3] == '\0');
    int parent_pid = (p[0] >= '0' && p[0] <= '9');
    int parent_self = (p[0] == 's' && p[1] == 'e' && p[2] == 'l' &&
                       p[3] == 'f' && p[4] == '\0');

    if (parent_etc &&
        ((n[0] == 's' && n[1] == 'h' && n[2] == 'a' && n[3] == 'd' &&
          n[4] == 'o' && n[5] == 'w' && n[6] == '\0') ||
         (n[0] == 'g' && n[1] == 's' && n[2] == 'h' && n[3] == 'a' &&
          n[4] == 'd' && n[5] == 'o' && n[6] == 'w' && n[7] == '\0') ||
         (n[0] == 's' && n[1] == 'u' && n[2] == 'd' && n[3] == 'o' &&
          n[4] == 'e' && n[5] == 'r' && n[6] == 's' && n[7] == '\0')))
        return 1;
    if (parent_proc && n[0] == 'k' && n[1] == 'a' && n[2] == 'l' &&
        n[3] == 'l' && n[4] == 's' && n[5] == 'y' && n[6] == 'm' &&
        n[7] == 's' && n[8] == '\0')
        return 1;
    if (parent_dev && n[0] == 'k' && n[1] == 'm' && n[2] == 'e' &&
        n[3] == 'm' && n[4] == '\0')
        return 1;
    if ((parent_pid || parent_self) && n[0] == 'm' && n[1] == 'e' &&
        n[2] == 'm' && n[3] == '\0')
        return 1;
    return 0;
}

static __always_inline int sys_comm_is_service(const char *c) {
    if (c[0] == 'n' && c[1] == 'g' && c[2] == 'i' && c[3] == 'n' &&
        c[4] == 'x' && c[5] == '\0')
        return 1;
    if (c[0] == 'a' && c[1] == 'p' && c[2] == 'a' && c[3] == 'c' &&
        c[4] == 'h' && c[5] == 'e' && c[6] == '2' && c[7] == '\0')
        return 1;
    if (c[0] == 'h' && c[1] == 't' && c[2] == 't' && c[3] == 'p' &&
        c[4] == 'd' && c[5] == '\0')
        return 1;
    if (c[0] == 'p' && c[1] == 'o' && c[2] == 's' && c[3] == 't' &&
        c[4] == 'g' && c[5] == 'r' && c[6] == 'e' && c[7] == 's' &&
        c[8] == '\0')
        return 1;
    if (c[0] == 'm' && c[1] == 'y' && c[2] == 's' && c[3] == 'q' &&
        c[4] == 'l' && c[5] == 'd' && c[6] == '\0')
        return 1;
    if (c[0] == 'r' && c[1] == 'e' && c[2] == 'd' && c[3] == 'i' &&
        c[4] == 's' && c[5] == '-' && c[6] == 's' && c[7] == 'e' &&
        c[8] == 'r' && c[9] == 'v' && c[10] == 'e' && c[11] == 'r' &&
        c[12] == '\0')
        return 1;
    if (c[0] == 'm' && c[1] == 'o' && c[2] == 'n' && c[3] == 'g' &&
        c[4] == 'o' && c[5] == 'd' && c[6] == '\0')
        return 1;
    if (c[0] == 'j' && c[1] == 'a' && c[2] == 'v' && c[3] == 'a' &&
        c[4] == '\0')
        return 1;
    if (c[0] == 'n' && c[1] == 'o' && c[2] == 'd' && c[3] == 'e' &&
        c[4] == '\0')
        return 1;
    if (c[0] == 'e' && c[1] == 'n' && c[2] == 'v' && c[3] == 'o' &&
        c[4] == 'y' && c[5] == '\0')
        return 1;
    if (c[0] == 'c' && c[1] == 'a' && c[2] == 'd' && c[3] == 'd' &&
        c[4] == 'y' && c[5] == '\0')
        return 1;
    return 0;
}

static __always_inline int sys_comm_is_shell(const char *c) {
    if (c[0] == 's' && c[1] == 'h' && c[2] == '\0')
        return 1;
    if (c[0] == 'd' && c[1] == 'a' && c[2] == 's' && c[3] == 'h' &&
        c[4] == '\0')
        return 1;
    if (c[0] == 'b' && c[1] == 'a' && c[2] == 's' && c[3] == 'h' &&
        c[4] == '\0')
        return 1;
    if (c[0] == 'z' && c[1] == 's' && c[2] == 'h' && c[3] == '\0')
        return 1;
    if (c[0] == 'p' && c[1] == 'y' && c[2] == 't' && c[3] == 'h' &&
        c[4] == 'o' && c[5] == 'n' && c[6] == '\0')
        return 1;
    if (c[0] == 'p' && c[1] == 'y' && c[2] == 't' && c[3] == 'h' &&
        c[4] == 'o' && c[5] == 'n' && c[6] == '3' && c[7] == '\0')
        return 1;
    if (c[0] == 'p' && c[1] == 'e' && c[2] == 'r' && c[3] == 'l' &&
        c[4] == '\0')
        return 1;
    if (c[0] == 'n' && c[1] == 'c' && c[2] == '\0')
        return 1;
    if (c[0] == 'n' && c[1] == 'c' && c[2] == 'a' && c[3] == 't' &&
        c[4] == '\0')
        return 1;
    if (c[0] == 's' && c[1] == 'o' && c[2] == 'c' && c[3] == 'a' &&
        c[4] == 't' && c[5] == '\0')
        return 1;
    if (c[0] == 'c' && c[1] == 'u' && c[2] == 'r' && c[3] == 'l' &&
        c[4] == '\0')
        return 1;
    if (c[0] == 'w' && c[1] == 'g' && c[2] == 'e' && c[3] == 't' &&
        c[4] == '\0')
        return 1;
    return 0;
}

static __always_inline void sys_read_parent_comm(struct sys_scratch *sc) {
    sc->parent_name[0] = 0;
    struct task_struct *t = bpf_get_current_task_btf();
    if (!t)
        return;
    struct task_struct *rp = 0;
    SYS_CORE_READ_INTO(&rp, t, real_parent);
    if (!rp)
        return;
    bpf_probe_read_kernel(sc->parent_name, SYS_COMM_LEN,
        __builtin_preserve_access_index(&rp->comm));
    sc->parent_name[SYS_COMM_LEN - 1] = 0;
}

/* -------------------------------------------------------------------------
 * Event / sample emitters
 * ------------------------------------------------------------------------- */
static __always_inline void sys_emit_event(struct sys_proc_state *ps,
                                           __u8 hook_id, __u8 action,
                                           __u8 enforce_applied, __u8 pred,
                                           __u8 conf, __u32 peer_ip4,
                                           __u16 peer_port,
                                           const struct sys_ctrl *ctrl,
                                           __u32 model_id) {
    struct sys_event *ev =
        bpf_ringbuf_reserve(&sys_events_rb, sizeof(*ev), 0);
    if (!ev) {
        sys_inc_stat(SYS_STAT_RING_DROP);
        return;
    }
    __u64 uidgid = bpf_get_current_uid_gid();
    ev->ts_ns = bpf_ktime_get_ns();
    ev->cgroup_id = ps->cgroup_id;
    ev->tgid = ps->tgid;
    ev->pid = (__u32)bpf_get_current_pid_tgid();
    ev->ppid = ps->ppid;
    ev->uid = (__u32)(uidgid & 0xFFFFFFFFULL);
    ev->euid = ps->last_euid;
    ev->peer_ip4 = peer_ip4;
    ev->peer_port = peer_port;
    ev->hook_id = hook_id;
    ev->action = action;
    ev->model_id = (__u8)model_id;
    ev->active_slot = ctrl ? (__u8)(ctrl->active_slot & 1U) : 0;
    ev->pred = pred;
    ev->conf = conf;
    ev->enforce_applied = enforce_applied;
    ev->peer_family = 0;
#pragma unroll
    for (int i = 0; i < 6; i++)
        ev->pad[i] = 0;
#pragma unroll
    for (int i = 0; i < SYS_COMM_LEN; i++)
        ev->comm[i] = ps->comm[i];

    struct sys_scratch *sc = sys_scratch();
    if (sc) {
        if (hook_id == SYS_HOOK_SOCK_CONNECT) {
            ev->peer_family = sc->peer_family;
#pragma unroll
            for (int i = 0; i < 16; i++)
                ev->peer_ip6[i] = sc->peer_ip6[i];
        } else {
            ev->peer_family = 0;
#pragma unroll
            for (int i = 0; i < 16; i++)
                ev->peer_ip6[i] = 0;
        }
        sc->peer_family = 0;
#pragma unroll
        for (int i = 0; i < 16; i++)
            sc->peer_ip6[i] = 0;
#pragma unroll
        for (int i = 0; i < V2_OUT_DIM; i++)
            ev->out[i] = sc->out[i];
#pragma unroll
        for (int i = 0; i < SYS_PATH_HINT_LEN; i++)
            ev->path_hint[i] = sc->path_hint[i];
    } else {
        ev->peer_family = 0;
#pragma unroll
        for (int i = 0; i < 16; i++)
            ev->peer_ip6[i] = 0;
#pragma unroll
        for (int i = 0; i < V2_OUT_DIM; i++)
            ev->out[i] = 0;
#pragma unroll
        for (int i = 0; i < SYS_PATH_HINT_LEN; i++)
            ev->path_hint[i] = 0;
    }

    bpf_ringbuf_submit(ev, 0);
    sys_inc_stat(SYS_STAT_RING_EMIT);
}

static __always_inline void sys_emit_sample(struct sys_proc_state *ps,
                                            __u8 hook_id, __u8 pred,
                                            __u8 conf,
                                            struct sys_scratch *sc) {
    struct sys_sample_event *sev =
        bpf_ringbuf_reserve(&sys_samples_rb, sizeof(*sev), 0);
    if (!sev) {
        sys_inc_stat(SYS_STAT_SAMPLE_DROP);
        return;
    }
    __u64 uidgid = bpf_get_current_uid_gid();
    sev->ts_ns = bpf_ktime_get_ns();
    sev->cgroup_id = ps->cgroup_id;
    sev->tgid = ps->tgid;
    sev->uid = (__u32)(uidgid & 0xFFFFFFFFULL);
    sev->euid = ps->last_euid;
    sev->hook_id = hook_id;
    sev->pred = pred;
    sev->conf = conf;
    sev->pad = 0;
#pragma unroll
    for (int i = 0; i < SYS_COMM_LEN; i++)
        sev->comm[i] = ps->comm[i];
#pragma unroll
    for (int i = 0; i < V2_IN_DIM; i++)
        sev->features[i] = sc->inputs[i];
#pragma unroll
    for (int i = 0; i < 16; i++)
        sev->reserved[i] = 0;
    bpf_ringbuf_submit(sev, 0);
    sys_inc_stat(SYS_STAT_SAMPLE_EMIT);
}

/* -------------------------------------------------------------------------
 * Shared neural evaluator (no tail calls; bpf_loop + shared subprogram)
 * ------------------------------------------------------------------------- */
struct sys_eval_ctx {
    const struct v2_model *m;
    const struct v2_luts *luts;
    struct sys_scratch *sc;
};

static long sys_l1_neuron_cb(__u64 h, void *ctx) {
    struct sys_eval_ctx *c = ctx;
    if (h >= V2_H1_DIM)
        return 1;
    c->sc->h1[h] = v2_eval_l1_neuron(c->m, c->luts, c->sc->inputs, (__u32)h);
    return 0;
}

static long sys_l2_neuron_cb(__u64 j, void *ctx) {
    struct sys_eval_ctx *c = ctx;
    if (j >= V2_H2_DIM)
        return 1;
    c->sc->h2[j] = v2_eval_l2_neuron(c->m, c->luts, c->sc->h1, (__u32)j);
    return 0;
}

/*
 * Sibling noinline helpers keep each BPF stack frame small and avoid
 * nesting big layers under bpf_loop's callback frame.
 */
static __attribute__((noinline)) void
sys_fill_features(struct sys_proc_state *ps, __u32 hook_id,
                  struct sys_scratch *sc) {
    sys_proc_to_features(ps, (__u8)hook_id, sc->inputs);
}

static __attribute__((noinline)) void
sys_run_l1_l2(struct sys_scratch *sc, struct v2_model *m,
              struct v2_luts *luts) {
    struct sys_eval_ctx ectx = {
        .m = m,
        .luts = luts,
        .sc = sc,
    };
    bpf_loop(V2_H1_DIM, sys_l1_neuron_cb, &ectx, 0);
    bpf_loop(V2_H2_DIM, sys_l2_neuron_cb, &ectx, 0);
}

// Intentionally mirrors v2_eval_l3_and_softmax in bpf/v2_core.h with unroll disabled
// to fit the Linux 6.8 eBPF verifier stack budget; keep in sync with v2_core.h on any model-math change.
static __attribute__((noinline)) int
sys_eval_l3_all(const struct v2_model *m, struct sys_scratch *sc,
                const struct v2_luts *luts) {
    __u32 sh = m->shift3;
    if (sh > V2_MAX_SHIFT)
        sh = V2_MAX_SHIFT;

    __u8 best = 0;
    __s32 best_val = -128;
#pragma clang loop unroll(disable)
    for (__u32 o = 0; o < V2_OUT_DIM; o++) {
        __u32 oi = o & (V2_OUT_DIM - 1);
        __s64 acc64 = (__s64)m->b3[oi];
#pragma clang loop unroll(disable)
        for (__u32 j = 0; j < V2_H2_DIM; j++) {
            __u32 ji = j & (V2_H2_DIM - 1);
            __s32 h2v = (__s32)sc->h2[ji];
            __s32 wv = (__s32)m->w3[oi][ji];
            acc64 += (__s64)h2v * (__s64)wv;
        }
        __s32 acc = v2_clamp_s32(acc64) >> sh;
        __s8 v = v2_clamp_s8(acc);
        sc->out[oi] = v;
        if (oi == 0 || (__s32)v > best_val) {
            best_val = (__s32)v;
            best = (__u8)oi;
        }
    }

    __u32 denom = 0;
    __u32 num = 1024;
    if (luts) {
        num = luts->exp_lut[0];
        if (num == 0)
            num = 1024;
#pragma clang loop unroll(disable)
        for (__u32 o = 0; o < V2_OUT_DIM; o++) {
            __u32 oi = o & (V2_OUT_DIM - 1);
            __s32 delta = best_val - (__s32)sc->out[oi];
            if (delta < 0)
                delta = 0;
            else if (delta > 255)
                delta = 255;
            denom += luts->exp_lut[(__u32)delta & 0xFFU];
        }
    }
    __u8 conf;
    if (denom == 0) {
        conf = 255;
    } else {
        __u32 c = (num * 255U) / denom;
        if (c > 255U)
            c = 255U;
        conf = (__u8)c;
    }
    return (int)(((__u32)conf << 8) | (__u32)best);
}

static __attribute__((noinline)) int
sys_run_l3_and_emit(struct sys_proc_state *ps, __u32 hook_id,
                    struct sys_scratch *sc, struct v2_model *m) {
    __u32 zero = 0;
    struct v2_luts *luts = bpf_map_lookup_elem(&sys_lut_map, &zero);
    int res = sys_eval_l3_all(m, sc, luts);
    __u8 pred = (__u8)(res & 0xFF);
    __u8 conf = (__u8)((res >> 8) & 0xFF);

    ps->last_pred = pred;
    ps->last_conf = conf;
    sys_inc_stat(SYS_STAT_EVAL_COUNT);

    struct sys_ctrl *ctrl = bpf_map_lookup_elem(&sys_ctrl_map, &zero);
    if (ctrl && (ctrl->flags & SYS_FLAG_RECORD_FEATURES))
        sys_emit_sample(ps, (__u8)hook_id, pred, conf, sc);

    return res;
}

/*
 * Shared MLP core (2 args — eBPF ABI limit is 5 registers per subprogram).
 * Returns -1 when evaluation could not run, otherwise
 * ((conf << 8) | pred).
 */
static __attribute__((noinline)) int
sys_eval_mlp_core(struct sys_proc_state *ps, __u32 hook_id) {
    __u32 zero = 0;
    struct sys_scratch *sc = bpf_map_lookup_elem(&sys_scratch_map, &zero);
    if (!sc) {
        sys_inc_stat(SYS_STAT_ERR);
        return -1;
    }
    if (sc->in_eval) {
        sys_inc_stat(SYS_STAT_REENTRANT_SKIP);
        return -1;
    }
    struct sys_ctrl *ctrl = bpf_map_lookup_elem(&sys_ctrl_map, &zero);
    if (!ctrl) {
        sys_inc_stat(SYS_STAT_ERR);
        return -1;
    }
    sys_resolve_policy(ps, ctrl, sc);
    __u32 model_id = (__u32)(sc->eff_model_id & (SYS_MAX_MODELS - 1));
    __u32 midx = model_id * 2U + (__u32)(ctrl->active_slot & 1U);
    struct v2_model *m = bpf_map_lookup_elem(&sys_model_map, &midx);
    struct v2_luts *luts = bpf_map_lookup_elem(&sys_lut_map, &zero);
    if (!m || !luts) {
        sys_inc_stat(SYS_STAT_ERR);
        return -1;
    }

    sc->in_eval = 1;
    sys_fill_features(ps, hook_id, sc);
    sys_run_l1_l2(sc, m, luts);
    int res = sys_run_l3_and_emit(ps, hook_id, sc, m);
    sc->in_eval = 0;
    return res;
}

/* Record a high-confidence anomaly into the per-cgroup aggregate map. */
static __attribute__((noinline)) void
sys_cgroup_observe_sc(struct sys_proc_state *ps, struct sys_scratch *sc,
                      __u32 conf) {
    __u64 cgid = ps->cgroup_id;
    if (!cgid)
        return;
    struct sys_cgroup_state *st = &sc->tmp_cg;
    struct sys_cgroup_state *cg = bpf_map_lookup_elem(&sys_cgroup_map, &cgid);
    if (cg) {
        st->last_ns = cg->last_ns;
        st->anom_score = cg->anom_score;
        st->crash_count = cg->crash_count;
        st->priv_count = cg->priv_count;
        st->rwx_count = cg->rwx_count;
    } else {
        st->last_ns = 0;
        st->anom_score = 0;
        st->crash_count = 0;
        st->priv_count = 0;
        st->rwx_count = 0;
    }
    st->last_ns = bpf_ktime_get_ns();
    __u32 add = (__u32)(conf >> 2);
    if (add == 0U)
        add = 1U;
    __u32 score = st->anom_score + add;
    st->anom_score = score > 255U ? 255U : score;
    if (ps->sigsegv_count > 0U || ps->sigabort_count > 0U)
        st->crash_count++;
    if ((ps->start_euid != 0U && ps->last_euid == 0U) ||
        (ps->flags & SYS_PFLAG_CRED_DRIFT))
        st->priv_count++;
    if (ps->flags & SYS_PFLAG_RWX_SEEN)
        st->rwx_count++;
    bpf_map_update_elem(&sys_cgroup_map, &cgid, st, BPF_ANY);
}

/*
 * Tier 1 (tracepoint / fentry) enforcement path: signal-based actions only.
 */
static __attribute__((noinline)) void
sys_eval_tp(struct sys_proc_state *ps, __u32 hook_id) {
    __u32 zero = 0;
    struct sys_ctrl *ctrl = bpf_map_lookup_elem(&sys_ctrl_map, &zero);
    if (!ctrl) {
        sys_inc_stat(SYS_STAT_ERR);
        return;
    }
    struct sys_scratch *sc = sys_scratch();
    if (!sc) {
        sys_inc_stat(SYS_STAT_ERR);
        return;
    }
    sys_resolve_policy(ps, ctrl, sc);

    __u8 stride = ctrl->eval_stride;
    if (stride > 1U) {
        int critical = (hook_id == SYS_HOOK_COMMIT_CREDS ||
                        hook_id == SYS_HOOK_SETUID ||
                        hook_id == SYS_HOOK_SIGNAL ||
                        hook_id == SYS_HOOK_BPF ||
                        hook_id == SYS_HOOK_KMOD);
        if (!critical && (ps->event_count % (__u64)stride) != 0ULL)
            return;
    }

    if (sys_fast_filter_skip(ctrl, ps, hook_id))
        return;
    ps->eval_skip_streak = 0;

    int res = sys_eval_mlp_core(ps, hook_id);
    if (res < 0)
        return;
    sys_update_risk_sig(ps);
    __u8 pred = (__u8)(res & 0xFF);
    __u8 conf = (__u8)((res >> 8) & 0xFF);
    __u8 hk = (__u8)hook_id;

    __u32 model_id = (__u32)sc->eff_model_id;

    __u32 pbit = 1U << (__u32)(pred & 7U);
    int match = ((sc->eff_policy_mask & pbit) != 0U) &&
                (conf >= sc->eff_conf_threshold);

    int scope_out = 0;
    if (ctrl->scope_cgroup_id != 0ULL &&
        ps->cgroup_id != ctrl->scope_cgroup_id) {
        if (match) {
            sys_inc_stat(SYS_STAT_SCOPE_BYPASS);
            scope_out = 1;
        }
    }

    if (sys_check_exempt_sc(ctrl, ps, sc)) {
        sys_inc_stat(SYS_STAT_ALLOWLIST_SKIP);
        return;
    }

    if (pred != 0U && conf >= sc->eff_conf_threshold)
        sys_cgroup_observe_sc(ps, sc, conf);

    if (match) {
        sys_inc_stat(SYS_STAT_ALERT_COUNT);
        __u8 action = SYS_ACT_AUDIT_ALERT;
        __u8 enforced = 0;
        if (!scope_out) {
            if (sc->eff_enforce_mode == SYS_ENFORCE_SIGSTOP) {
                bpf_send_signal(SIGSTOP);
                sys_inc_stat(SYS_STAT_SIG_STOP);
                action = SYS_ACT_SIG_STOP;
                enforced = 1;
            } else if (sc->eff_enforce_mode == SYS_ENFORCE_SIGKILL) {
                bpf_send_signal(SIGKILL);
                sys_inc_stat(SYS_STAT_SIG_KILL);
                action = SYS_ACT_SIG_KILL;
                enforced = 1;
            }
        }
        ps->last_verdict = action;
        sys_emit_event(ps, hk, action, enforced, pred, conf, 0, 0, ctrl,
                       model_id);
        return;
    }

    if (ctrl->flags & SYS_FLAG_AUDIT_ALL) {
        ps->last_verdict = SYS_ACT_AUDIT_ALLOW;
        sys_emit_event(ps, hk, SYS_ACT_AUDIT_ALLOW, 0, pred, conf, 0, 0,
                       ctrl, model_id);
    }
}

/*
 * Tier 2 (BPF LSM) synchronous enforcement path: returns -EPERM to deny.
 * MUST NEVER call bpf_send_signal (not permitted in LSM programs).
 */
static __attribute__((noinline)) int
sys_eval_lsm(struct sys_proc_state *ps, __u32 hook_id, __u32 peer_ip4,
             __u16 peer_port) {
    __u32 zero = 0;
    struct sys_ctrl *ctrl = bpf_map_lookup_elem(&sys_ctrl_map, &zero);
    if (!ctrl) {
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    struct sys_scratch *sc = sys_scratch();
    if (!sc) {
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    sys_resolve_policy(ps, ctrl, sc);
    if (sys_fast_filter_skip(ctrl, ps, hook_id))
        return 0;
    ps->eval_skip_streak = 0;

    int res = sys_eval_mlp_core(ps, hook_id);
    if (res < 0)
        return 0;
    sys_update_risk_sig(ps);
    __u8 pred = (__u8)(res & 0xFF);
    __u8 conf = (__u8)((res >> 8) & 0xFF);
    __u8 hk = (__u8)hook_id;

    __u32 model_id = (__u32)sc->eff_model_id;

    __u32 pbit = 1U << (__u32)(pred & 7U);
    int match = ((sc->eff_policy_mask & pbit) != 0U) &&
                (conf >= sc->eff_conf_threshold);

    int scope_out = 0;
    if (ctrl->scope_cgroup_id != 0ULL &&
        ps->cgroup_id != ctrl->scope_cgroup_id) {
        if (match) {
            sys_inc_stat(SYS_STAT_SCOPE_BYPASS);
            scope_out = 1;
        }
    }

    if (sys_check_exempt_sc(ctrl, ps, sc)) {
        sys_inc_stat(SYS_STAT_ALLOWLIST_SKIP);
        return 0;
    }

    if (pred != 0U && conf >= sc->eff_conf_threshold)
        sys_cgroup_observe_sc(ps, sc, conf);

    if (match && !scope_out && sc->eff_enforce_mode == SYS_ENFORCE_LSM) {
        sys_inc_stat(SYS_STAT_ALERT_COUNT);
        sys_inc_stat(SYS_STAT_LSM_DENY);
        ps->last_verdict = SYS_ACT_LSM_DENY;
        sys_emit_event(ps, hk, SYS_ACT_LSM_DENY, 1, pred, conf, peer_ip4,
                       peer_port, ctrl, model_id);
        return -EPERM;
    }
    if (match) {
        sys_inc_stat(SYS_STAT_ALERT_COUNT);
        ps->last_verdict = SYS_ACT_AUDIT_ALERT;
        sys_emit_event(ps, hk, SYS_ACT_AUDIT_ALERT, 0, pred, conf, peer_ip4,
                       peer_port, ctrl, model_id);
        return 0;
    }
    if (ctrl->flags & SYS_FLAG_AUDIT_ALL) {
        ps->last_verdict = SYS_ACT_AUDIT_ALLOW;
        sys_emit_event(ps, hk, SYS_ACT_AUDIT_ALLOW, 0, pred, conf, peer_ip4,
                       peer_port, ctrl, model_id);
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Tier 1: Tracepoints + fentry
 * ------------------------------------------------------------------------- */
SEC("tracepoint/sched/sched_process_fork")
int sys_tp_fork(struct trace_event_raw_sched_process_fork *ctx) {
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 parent_tgid = (__u32)(pidtgid >> 32);
    __u32 parent_pid = (__u32)ctx->parent_pid;
    if (ctx->child_pid == 0U)
        return 0;

    struct sys_proc_state *parent =
        bpf_map_lookup_elem(&sys_proc_map, &parent_tgid);
    if (!parent && parent_pid != 0U)
        parent = bpf_map_lookup_elem(&sys_proc_map, &parent_pid);
    if (parent) {
        parent->fork_count++;
        sys_touch_proc(parent, SYS_HOOK_FORK);
    }
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int sys_tp_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_EXEC);
    if (!ps) {
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    ps->exec_count++;

    struct sys_scratch *sc = sys_scratch();
    if (sc) {
        __u32 loc = ctx->__data_loc_filename;
        if (loc & 0xFFFFU) {
            bpf_probe_read_kernel_str(sc->path_hint, SYS_PATH_HINT_LEN,
                                      (char *)ctx + (loc & 0xFFFFU));
        } else {
            sc->path_hint[0] = 0;
        }
        ps->flags |= sys_classify_path(sc->path_hint);
        sys_read_parent_comm(sc);
        if (sys_comm_is_service(sc->parent_name) &&
            sys_comm_is_shell(ps->comm))
            ps->flags |= SYS_PFLAG_SHELL_FROM_SVC;
    }
    sys_eval_tp(ps, SYS_HOOK_EXEC);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int sys_tp_exit(void *ctx) {
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);
    __u32 pid = (__u32)pidtgid;
    if (tgid == 0U || pid != tgid)
        return 0;

    struct sys_proc_state *ps = bpf_map_lookup_elem(&sys_proc_map, &tgid);
    if (!ps)
        return 0;

    if ((ps->sigsegv_count > 0U || ps->sigabort_count > 0U ||
         ps->crash_respawn_count > 0U) &&
        ps->ppid != 0U && ps->ppid != tgid) {
        __u32 ppid = ps->ppid;
        struct sys_proc_state *parent =
            bpf_map_lookup_elem(&sys_proc_map, &ppid);
        if (parent) {
            __u32 add = ps->crash_respawn_count + 1U;
            if (parent->crash_respawn_count <= 0xFFFFFFFFU - add)
                parent->crash_respawn_count += add;
            else
                parent->crash_respawn_count = 0xFFFFFFFFU;
        }
    }

    bpf_map_delete_elem(&sys_proc_map, &tgid);
    sys_inc_stat(SYS_STAT_PROC_EXIT);
    return 0;
}

SEC("tracepoint/signal/signal_generate")
int sys_tp_signal(struct trace_event_raw_signal_generate *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_SIGNAL);
    if (!ps)
        return 0;

    int sig = ctx->sig;
    if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGSYS) {
        ps->sigsegv_count++;
        sys_inc_stat(SYS_STAT_MEM_ANOM_HITS);
    } else if (sig == SIGABRT) {
        ps->sigabort_count++;
        sys_inc_stat(SYS_STAT_MEM_ANOM_HITS);
    }
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_SIGNAL);
    return 0;
}

SEC("fentry/commit_creds")
int SYS_BPF_PROG(sys_fentry_commit_creds, struct cred *new) {
    struct sys_proc_state *ps = sys_current_proc();
    if (!ps) {
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    sys_touch_proc(ps, SYS_HOOK_COMMIT_CREDS);
    __u32 new_euid = sys_cred_euid(new);
    __u64 new_caps = sys_cred_caps(new);
    sys_sync_cred(ps, new_euid, new_caps, 0);
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_COMMIT_CREDS);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_mprotect")
int sys_tp_mprotect(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_MPROTECT);
    if (!ps)
        return 0;
    unsigned long prot = (unsigned long)ctx->args[2];
    if (prot & PROT_EXEC) {
        ps->mprotect_exec_count++;
        ps->flags |= SYS_PFLAG_RWX_SEEN;
        sys_inc_stat(SYS_STAT_MEM_ANOM_HITS);
    }
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_MPROTECT);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int sys_tp_memfd_create(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_MEMFD);
    if (!ps)
        return 0;
    ps->memfd_count++;
    ps->flags |= SYS_PFLAG_MEMFD_EXEC;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_MEMFD);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int sys_tp_ptrace(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_PTRACE);
    if (!ps)
        return 0;
    ps->ptrace_count++;
    ps->flags |= SYS_PFLAG_PTRACE_SEEN;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_PTRACE);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_unshare")
int sys_tp_unshare(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_NS);
    if (!ps)
        return 0;
    ps->ns_count++;
    ps->flags |= SYS_PFLAG_NS_CHANGE;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_NS);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_bpf")
int sys_tp_bpf(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_BPF);
    if (!ps)
        return 0;
    ps->bpf_kmod_count++;
    ps->flags |= SYS_PFLAG_BPF_SEEN;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_BPF);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_userfaultfd")
int sys_tp_userfaultfd(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_EXPLOIT_PRIM);
    if (!ps)
        return 0;
    ps->exploit_prim_count++;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_EXPLOIT_PRIM);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setns")
int sys_tp_setns(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_NS);
    if (!ps)
        return 0;
    ps->ns_count++;
    ps->flags |= SYS_PFLAG_NS_CHANGE;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_NS);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int sys_tp_io_uring(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_EXPLOIT_PRIM);
    if (!ps)
        return 0;
    ps->exploit_prim_count++;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_EXPLOIT_PRIM);
    return 0;
}

SEC("tracepoint/io_uring/io_uring_submit_req")
int sys_tp_io_uring_submit(struct trace_event_raw_io_uring_submit_req *ctx) {
    __u8 op = 0;
    /* BPF_FIELD_EXISTS = 2: CO-RE relocates opcode across mainline and PREEMPT_LAZY kernels. */
    if (!__builtin_preserve_field_info(ctx->opcode, 2))
        return 0;
    op = ctx->opcode;
    if (op != 16 && op != 18 && op != 28 && op != 45 && op != 46)
        return 0;
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_EXPLOIT_PRIM);
    if (!ps)
        return 0;
    ps->exploit_prim_count++;
    if (op == 16 || op == 45)
        ps->sock_connect_count++;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_EXPLOIT_PRIM);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_process_vm_writev")
int sys_tp_process_vm_writev(struct syscall_trace_enter *ctx) {
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_PTRACE);
    if (!ps)
        return 0;
    ps->ptrace_count++;
    ps->flags |= SYS_PFLAG_PTRACE_SEEN;
    sys_clear_path_hint();
    sys_eval_tp(ps, SYS_HOOK_PTRACE);
    return 0;
}

/* -------------------------------------------------------------------------
 * Tier 2: Synchronous BPF LSM
 * ------------------------------------------------------------------------- */
SEC("lsm/bprm_check_security")
int SYS_BPF_PROG(sys_lsm_bprm, struct linux_binprm *bprm, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    struct sys_proc_state *ps = sys_current_proc();
    if (!ps) {
        sys_inc_stat(SYS_STAT_ERR);
        return 0;
    }
    sys_touch_proc(ps, SYS_HOOK_EXEC);
    const struct cred *cred = sys_current_cred();
    sys_sync_cred(ps, sys_cred_euid(cred), sys_cred_caps(cred), 0);

    struct sys_scratch *sc = sys_scratch();
    if (sc) {
        const char *fn = 0;
        SYS_CORE_READ_INTO(&fn, bprm, filename);
        sc->path_hint[0] = 0;
        if (fn)
            bpf_probe_read_kernel_str(sc->path_hint, SYS_PATH_HINT_LEN, fn);
        ps->flags |= sys_classify_path(sc->path_hint);
        sys_read_parent_comm(sc);
        if (sys_comm_is_service(sc->parent_name) &&
            sys_comm_is_shell(ps->comm))
            ps->flags |= SYS_PFLAG_SHELL_FROM_SVC;
    }
    return sys_eval_lsm(ps, SYS_HOOK_EXEC, 0, 0) ? -EPERM : 0;
}

SEC("lsm/file_mprotect")
int SYS_BPF_PROG(sys_lsm_mprotect, struct vm_area_struct *vma,
                 unsigned long reqprot, unsigned long prot, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    if (!(prot & PROT_EXEC))
        return 0;

    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_MPROTECT);
    if (!ps)
        return 0;
    ps->mprotect_exec_count++;
    __u64 vm_flags = 0ULL;
    if (vma)
        SYS_CORE_READ_INTO(&vm_flags, vma, vm_flags);
    if ((reqprot & PROT_WRITE) || (vm_flags & VM_WRITE)) {
        ps->rwx_seq_count++;
        ps->flags |= SYS_PFLAG_RWX_SEEN;
    }
    sys_inc_stat(SYS_STAT_MEM_ANOM_HITS);
    sys_clear_path_hint();
    return sys_eval_lsm(ps, SYS_HOOK_MPROTECT, 0, 0) ? -EPERM : 0;
}

SEC("lsm/mmap_file")
int SYS_BPF_PROG(sys_lsm_mmap, struct file *file, unsigned long reqprot,
                 unsigned long prot, unsigned long flags, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    int rwx = (prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC);
    int anon_exec = (file == 0) && ((prot & PROT_EXEC) != 0);
    if (!rwx && !anon_exec)
        return 0;

    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_MMAP);
    if (!ps)
        return 0;
    ps->mmap_rwx_count++;
    ps->flags |= SYS_PFLAG_RWX_SEEN;
    sys_clear_path_hint();
    return sys_eval_lsm(ps, SYS_HOOK_MMAP, 0, 0) ? -EPERM : 0;
}

SEC("lsm/task_fix_setuid")
int SYS_BPF_PROG(sys_lsm_setuid, struct cred *new, const struct cred *old,
                 int flags, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_SETUID);
    if (!ps)
        return 0;
    ps->setuid_count++;
    __u32 new_euid = sys_cred_euid(new);
    __u64 new_caps = sys_cred_caps(new);
    (void)old;
    sys_sync_cred(ps, new_euid, new_caps, 1);
    sys_clear_path_hint();
    return sys_eval_lsm(ps, SYS_HOOK_SETUID, 0, 0) ? -EPERM : 0;
}

SEC("lsm/ptrace_access_check")
int SYS_BPF_PROG(sys_lsm_ptrace, struct task_struct *child, unsigned int mode,
                 int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_PTRACE);
    if (!ps)
        return 0;
    ps->ptrace_count++;
    ps->flags |= SYS_PFLAG_PTRACE_SEEN;
    sys_clear_path_hint();
    return sys_eval_lsm(ps, SYS_HOOK_PTRACE, 0, 0) ? -EPERM : 0;
}

SEC("lsm/file_open")
int SYS_BPF_PROG(sys_lsm_file_open, struct file *file, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    if (!file)
        return 0;
    struct sys_scratch *sc = sys_scratch();
    if (!sc)
        return 0;

    struct dentry *de = 0;
    SYS_CORE_READ_INTO(&de, file, f_path.dentry);
    const unsigned char *name = 0;
    if (de)
        SYS_CORE_READ_INTO(&name, de, d_name.name);
    sc->path_hint[0] = 0;
    if (name)
        bpf_probe_read_kernel_str(sc->path_hint, SYS_PATH_HINT_LEN, name);

    struct dentry *pde = 0;
    if (de)
        SYS_CORE_READ_INTO(&pde, de, d_parent);
    const unsigned char *pname = 0;
    if (pde)
        SYS_CORE_READ_INTO(&pname, pde, d_name.name);
    sc->parent_name[0] = 0;
    if (pname)
        bpf_probe_read_kernel_str(sc->parent_name, SYS_PATH_HINT_LEN, pname);

    if (!sys_path_is_sensitive(sc->parent_name, sc->path_hint))
        return 0;

    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_FILE_OPEN);
    if (!ps)
        return 0;
    ps->sensitive_open_count++;
    ps->flags |= SYS_PFLAG_SENSITIVE_OPEN;
    return sys_eval_lsm(ps, SYS_HOOK_FILE_OPEN, 0, 0) ? -EPERM : 0;
}

SEC("lsm/socket_connect")
int SYS_BPF_PROG(sys_lsm_socket_connect, struct socket *sock,
                 struct sockaddr *address, int addrlen, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    struct sys_scratch *sc = sys_scratch();
    if (!sc)
        return 0;
    sc->peer_family = 0;
#pragma unroll
    for (int i = 0; i < 16; i++)
        sc->peer_ip6[i] = 0;
    if (!address || addrlen < (int)sizeof(struct sockaddr_in))
        return 0;
    __u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family);
    if (family != AF_INET && family != AF_INET6)
        return 0;

    __u32 peer_ip4 = 0;
    __u16 peer_port = 0;
    if (family == AF_INET) {
        if (addrlen < (int)sizeof(struct sockaddr_in))
            return 0;
        struct sockaddr_in *sin = (struct sockaddr_in *)address;
        __be32 ip = 0;
        __be16 port = 0;
        bpf_probe_read_kernel(&ip, sizeof(ip), &sin->sin_addr.s_addr);
        bpf_probe_read_kernel(&port, sizeof(port), &sin->sin_port);
        sc->peer_family = AF_INET;
        peer_ip4 = (__u32)ip;
        peer_port = bpf_ntohs(port);
#pragma unroll
        for (int i = 0; i < 10; i++)
            sc->tmp_peer.addr[i] = 0;
        sc->tmp_peer.addr[10] = 0xff;
        sc->tmp_peer.addr[11] = 0xff;
        bpf_probe_read_kernel(&sc->tmp_peer.addr[12], 4,
                              &sin->sin_addr.s_addr);
    } else {
        if (addrlen < (int)sizeof(struct sockaddr_in6))
            return 0;
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
        __be16 port = 0;
        bpf_probe_read_kernel(&port, sizeof(port), &sin6->sin6_port);
        bpf_probe_read_kernel(sc->tmp_peer.addr, sizeof(sc->tmp_peer.addr),
                              &sin6->sin6_addr);
#pragma unroll
        for (int i = 0; i < 16; i++)
            sc->peer_ip6[i] = sc->tmp_peer.addr[i];
        sc->peer_family = AF_INET6;
        peer_port = bpf_ntohs(port);
    }

    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_SOCK_CONNECT);
    if (!ps)
        return 0;
    ps->sock_connect_count++;
    sys_check_suspect_peer(ps, sc);
    if (ps->flags & SYS_PFLAG_RWX_SEEN)
        ps->rwx_seq_count++;
    sys_clear_path_hint();
    int verdict = sys_eval_lsm(ps, SYS_HOOK_SOCK_CONNECT, peer_ip4,
                               peer_port) ? -EPERM : 0;
    sc->peer_family = 0;
#pragma unroll
    for (int i = 0; i < 16; i++)
        sc->peer_ip6[i] = 0;
    return verdict;
}

SEC("lsm/bpf")
int SYS_BPF_PROG(sys_lsm_bpf, int cmd, union bpf_attr *attr,
                 unsigned int size, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_BPF);
    if (!ps)
        return 0;
    ps->bpf_kmod_count++;
    ps->flags |= SYS_PFLAG_BPF_SEEN;
    sys_clear_path_hint();
    return sys_eval_lsm(ps, SYS_HOOK_BPF, 0, 0) ? -EPERM : 0;
}

SEC("lsm/kernel_module_request")
int SYS_BPF_PROG(sys_lsm_kmod, char *kmod_name, int ret) {
    if (ret != 0)
        return sys_lsm_ret(ret);
    struct sys_proc_state *ps = sys_begin_tp(SYS_HOOK_KMOD);
    if (!ps)
        return 0;
    ps->bpf_kmod_count++;
    ps->flags |= SYS_PFLAG_KMOD_SEEN;
    sys_clear_path_hint();
    return sys_eval_lsm(ps, SYS_HOOK_KMOD, 0, 0) ? -EPERM : 0;
}
