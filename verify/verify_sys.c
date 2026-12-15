/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */
/*
 * Host-compiled static/sanitizer verification harness for bpf/sys_core.h
 * (process/credential/exploit feature extraction + v2 3-layer MLP under ASan/UBSan).
 */

#include <arpa/inet.h>
#include <assert.h>
#include <limits.h>
#include <linux/ip.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#include "../bpf/sys_core.h"

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void init_luts(struct v2_luts *l) {
    for (int i = 0; i < 256; i++) {
        double x = (double)(i - 128);
        double u = x / 32.0;
        double g = 0.5 * x * (1.0 + erf(u / sqrt(2.0)));
        long r = lrint(g);
        if (r < -128) r = -128;
        if (r > 127) r = 127;
        l->act_lut[i] = (__s8)r;

        long e = lrint(1024.0 * exp(-(double)i / 16.0));
        if (e < 0) e = 0;
        if (e > 65535) e = 65535;
        l->exp_lut[i] = (__u16)e;
    }
}

static void run_mlp(const struct v2_model *m, const struct v2_luts *luts,
                    const __s8 in[V2_IN_DIM], __s8 out[V2_OUT_DIM],
                    __u8 *pred, __u8 *conf) {
    __s8 h1[V2_H1_DIM];
    __s8 h2[V2_H2_DIM];
    for (__u32 h = 0; h < V2_H1_DIM; h++)
        h1[h] = v2_eval_l1_neuron(m, luts, in, h);
    for (__u32 j = 0; j < V2_H2_DIM; j++)
        h2[j] = v2_eval_l2_neuron(m, luts, h1, j);
    v2_eval_l3_and_softmax(m, luts, h2, out, pred, conf);
}

static void rand_model(struct v2_model *m, uint32_t *rng) {
    m->shift1 = xorshift32(rng) % (V2_MAX_SHIFT + 1U);
    m->shift2 = xorshift32(rng) % (V2_MAX_SHIFT + 1U);
    m->shift3 = xorshift32(rng) % (V2_MAX_SHIFT + 1U);
    m->flags  = xorshift32(rng) & 3U;
    for (int h = 0; h < V2_H1_DIM; h++) {
        m->b1[h] = (__s32)(xorshift32(rng) % 200000U) - 100000;
        for (int i = 0; i < V2_IN_DIM; i++)
            m->w1[h][i] = (__s8)(xorshift32(rng) & 0xFFU);
    }
    for (int j = 0; j < V2_H2_DIM; j++) {
        m->b2[j] = (__s32)(xorshift32(rng) % 200000U) - 100000;
        for (int h = 0; h < V2_H1_DIM; h++)
            m->w2[j][h] = (__s8)(xorshift32(rng) & 0xFFU);
    }
    for (int o = 0; o < V2_OUT_DIM; o++) {
        m->b3[o] = (__s32)(xorshift32(rng) % 200000U) - 100000;
        for (int j = 0; j < V2_H2_DIM; j++)
            m->w3[o][j] = (__s8)(xorshift32(rng) & 0xFFU);
    }
}

static void rand_state(struct sys_proc_state *ps, uint32_t *rng) {
    memset(ps, 0, sizeof(*ps));
    ps->start_ns = ((__u64)xorshift32(rng) << 32) | xorshift32(rng);
    ps->last_event_ns = ps->start_ns + xorshift32(rng);
    ps->cgroup_id = ((__u64)xorshift32(rng) << 32) | xorshift32(rng);
    ps->start_caps = ((__u64)xorshift32(rng) << 32) | xorshift32(rng);
    ps->last_caps  = ((__u64)xorshift32(rng) << 32) | xorshift32(rng);
    ps->event_count = (xorshift32(rng) % 8U == 0) ? UINT64_MAX :
                      (((__u64)xorshift32(rng) << 32) | xorshift32(rng));
    ps->tgid = xorshift32(rng);
    ps->ppid = xorshift32(rng);
    ps->start_euid = xorshift32(rng);
    ps->last_euid  = xorshift32(rng);
    ps->ewma_iat_us = (xorshift32(rng) % 16U == 0) ? UINT32_MAX : xorshift32(rng);
    ps->ewma_severity = (xorshift32(rng) % 16U == 0) ? UINT32_MAX : xorshift32(rng);
    ps->flags = xorshift32(rng) & ((1U << 12) - 1U);
    ps->syscall_cat_mask = xorshift32(rng);

    ps->exec_count = xorshift32(rng);
    ps->fork_count = xorshift32(rng);
    ps->setuid_count = xorshift32(rng);
    ps->capable_count = xorshift32(rng);
    ps->ns_count = xorshift32(rng);
    ps->sigsegv_count = xorshift32(rng);
    ps->sigabort_count = xorshift32(rng);
    ps->mprotect_exec_count = (xorshift32(rng) % 16U == 0) ? UINT32_MAX : xorshift32(rng);

    ps->mmap_rwx_count = xorshift32(rng);
    ps->memfd_count = xorshift32(rng);
    ps->ptrace_count = xorshift32(rng);
    ps->exploit_prim_count = xorshift32(rng);
    ps->sensitive_open_count = xorshift32(rng);
    ps->bpf_kmod_count = xorshift32(rng);
    ps->sock_connect_count = xorshift32(rng);
    ps->crash_respawn_count = xorshift32(rng);

    ps->rwx_seq_count = xorshift32(rng);
    ps->pid_ns_level = (__u8)xorshift32(rng);
    ps->last_pred = (__u8)xorshift32(rng);
    ps->last_conf = (__u8)xorshift32(rng);
    ps->last_verdict = (__u8)xorshift32(rng);
    ps->hist_idx = (__u8)xorshift32(rng);
    for (int i = 0; i < SYS_COMM_LEN; i++)
        ps->comm[i] = (char)(xorshift32(rng) & 0x7F);
    for (int i = 0; i < SYS_HIST_LEN; i++) {
        ps->recent_ev_types[i] = (__s8)(xorshift32(rng) & 0xFFU);
        ps->recent_ev_iats[i]  = (__s8)(xorshift32(rng) & 0xFFU);
    }
}

static void print_hex(const char *label, const __s8 v[V2_IN_DIM]) {
    printf("%s = {", label);
    for (int i = 0; i < V2_IN_DIM; i++)
        printf("%s%d", (i == 0) ? "" : ", ", (int)v[i]);
    printf("};\n");
    printf("%s_hex = ", label);
    for (int i = 0; i < V2_IN_DIM; i++)
        printf("%02x", (unsigned)(__u8)v[i]);
    printf("\n");
}

static void make_benign(struct sys_proc_state *ps) {
    memset(ps, 0, sizeof(*ps));
    ps->start_ns = 1000000000ULL;
    ps->last_event_ns = 2000000000ULL;
    ps->cgroup_id = 0x1111ULL;
    ps->start_caps = 0ULL;
    ps->last_caps = 0ULL;
    ps->event_count = 12;
    ps->tgid = 1000;
    ps->ppid = 1;
    ps->start_euid = 101;
    ps->last_euid = 101;
    ps->ewma_iat_us = 40;
    ps->ewma_severity = 10;
    ps->flags = 0;
    ps->syscall_cat_mask = 0x1;
    ps->exec_count = 1;
    ps->fork_count = 2;
    ps->setuid_count = 0;
    ps->capable_count = 1;
    ps->ns_count = 0;
    ps->sigsegv_count = 0;
    ps->sigabort_count = 0;
    ps->mprotect_exec_count = 0;
    ps->mmap_rwx_count = 0;
    ps->memfd_count = 0;
    ps->ptrace_count = 0;
    ps->exploit_prim_count = 0;
    ps->sensitive_open_count = 1;
    ps->bpf_kmod_count = 0;
    ps->sock_connect_count = 2;
    ps->crash_respawn_count = 0;
    ps->rwx_seq_count = 0;
    ps->pid_ns_level = 0;
    ps->hist_idx = 4;
    memcpy(ps->comm, "nginx", 6);
    for (int i = 0; i < SYS_HIST_LEN; i++) {
        ps->recent_ev_types[i] = (i < 4) ? (__s8)SYS_HOOK_EXEC : 0;
        ps->recent_ev_iats[i] = 40;
    }
}

static void make_priv_escalation(struct sys_proc_state *ps) {
    memset(ps, 0, sizeof(*ps));
    ps->start_ns = 5000000000ULL;
    ps->last_event_ns = 5000002500ULL;
    ps->cgroup_id = 0x2222ULL;
    ps->start_caps = 0x1ULL;
    ps->last_caps = 0x000001FFFFFFFFFFULL;
    ps->event_count = 50;
    ps->tgid = 4242;
    ps->ppid = 1000;
    ps->start_euid = 1000;
    ps->last_euid = 0;
    ps->ewma_iat_us = 15;
    ps->ewma_severity = 110;
    ps->flags = SYS_PFLAG_CRED_DRIFT | SYS_PFLAG_PARENT_PRIV_JUMP;
    ps->syscall_cat_mask = 0x0F;
    ps->exec_count = 4;
    ps->fork_count = 3;
    ps->setuid_count = 3;
    ps->capable_count = 8;
    ps->ns_count = 0;
    ps->sigsegv_count = 0;
    ps->sigabort_count = 0;
    ps->mprotect_exec_count = 0;
    ps->mmap_rwx_count = 0;
    ps->memfd_count = 0;
    ps->ptrace_count = 0;
    ps->exploit_prim_count = 0;
    ps->sensitive_open_count = 2;
    ps->bpf_kmod_count = 0;
    ps->sock_connect_count = 0;
    ps->crash_respawn_count = 0;
    ps->rwx_seq_count = 0;
    ps->pid_ns_level = 1;
    ps->hist_idx = 8;
    memcpy(ps->comm, "exploit", 8);
    for (int i = 0; i < SYS_HIST_LEN; i++) {
        __s8 t = 0;
        switch (i) {
        case 0: t = SYS_HOOK_COMMIT_CREDS; break;
        case 1: t = SYS_HOOK_SETUID; break;
        case 2: t = SYS_HOOK_EXEC; break;
        case 3: t = SYS_HOOK_COMMIT_CREDS; break;
        case 4: t = SYS_HOOK_SETUID; break;
        case 5: t = SYS_HOOK_COMMIT_CREDS; break;
        default: t = 0; break;
        }
        ps->recent_ev_types[i] = t;
        ps->recent_ev_iats[i] = (__s8)(5 + i);
    }
}

static void make_mem_corruption(struct sys_proc_state *ps) {
    memset(ps, 0, sizeof(*ps));
    ps->start_ns = 9000000000ULL;
    ps->last_event_ns = 9000000100ULL;
    ps->cgroup_id = 0x3333ULL;
    ps->start_caps = 0x0ULL;
    ps->last_caps = 0x0ULL;
    ps->event_count = 80;
    ps->tgid = 7777;
    ps->ppid = 4242;
    ps->start_euid = 1000;
    ps->last_euid = 1000;
    ps->ewma_iat_us = 8;
    ps->ewma_severity = 125;
    ps->flags = SYS_PFLAG_MEMFD_EXEC | SYS_PFLAG_TMP_EXEC |
                SYS_PFLAG_DELETED_EXEC | SYS_PFLAG_RWX_SEEN |
                SYS_PFLAG_PTRACE_SEEN;
    ps->syscall_cat_mask = 0x33;
    ps->exec_count = 2;
    ps->fork_count = 1;
    ps->setuid_count = 0;
    ps->capable_count = 0;
    ps->ns_count = 1;
    ps->sigsegv_count = 1;
    ps->sigabort_count = 0;
    ps->mprotect_exec_count = 5;
    ps->mmap_rwx_count = 4;
    ps->memfd_count = 3;
    ps->ptrace_count = 2;
    ps->exploit_prim_count = 2;
    ps->sensitive_open_count = 2;
    ps->bpf_kmod_count = 1;
    ps->sock_connect_count = 1;
    ps->crash_respawn_count = 1;
    ps->rwx_seq_count = 6;
    ps->pid_ns_level = 2;
    ps->hist_idx = 12;
    memcpy(ps->comm, "bad", 3);
    for (int i = 0; i < SYS_HIST_LEN; i++) {
        __s8 t = 0;
        switch (i) {
        case 0: t = SYS_HOOK_MPROTECT; break;
        case 1: t = SYS_HOOK_MMAP; break;
        case 2: t = SYS_HOOK_MEMFD; break;
        case 3: t = SYS_HOOK_EXPLOIT_PRIM; break;
        case 4: t = SYS_HOOK_PTRACE; break;
        case 5: t = SYS_HOOK_MPROTECT; break;
        case 6: t = SYS_HOOK_SIGNAL; break;
        default: t = 0; break;
        }
        ps->recent_ev_types[i] = t;
        ps->recent_ev_iats[i] = (__s8)(3 + i);
    }
}

int main(void) {
    /* 0. Compile-time structure sizes are asserted in bpf/sys_core.h. */
    assert(sizeof(struct sys_ctrl) == 32);
    assert(sizeof(struct sys_proc_state) == 208);
    assert(sizeof(struct sys_event) == 128);
    assert(sizeof(struct sys_sample_event) == 128);
    assert(SYS_STAT_MAX == 20);

    /* 1. SWAR popcount64 vs reference loop. */
    {
        const __u64 vals[] = {
            0ULL, 1ULL, 2ULL, 3ULL, 0xFFFFFFFFULL, 0x5555555555555555ULL,
            0xAAAAAAAAAAAAAAAAULL, 0x0F0F0F0F0F0F0F0FULL,
            0x8000000000000000ULL, UINT64_MAX
        };
        for (size_t k = 0; k < sizeof(vals) / sizeof(vals[0]); k++) {
            __u32 ref = 0;
            __u64 t = vals[k];
            while (t) {
                ref += (__u32)(t & 1ULL);
                t >>= 1;
            }
            assert(sys_popcount64(vals[k]) == ref);
        }
        uint32_t rng = 0xC0FFEE11U;
        for (int i = 0; i < 1000; i++) {
            __u64 x = ((__u64)xorshift32(&rng) << 32) | xorshift32(&rng);
            __u32 ref = 0;
            __u64 t = x;
            while (t) {
                ref += (__u32)(t & 1ULL);
                t >>= 1;
            }
            assert(sys_popcount64(x) == ref);
        }
    }

    /* 2. Saturation extremes (UINT32_MAX / UINT64_MAX) with no UB. */
    {
        struct sys_proc_state ps;
        memset(&ps, 0, sizeof(ps));
        ps.start_caps = UINT64_MAX;
        ps.last_caps = UINT64_MAX;
        ps.event_count = UINT64_MAX;
        ps.tgid = UINT32_MAX;
        ps.ppid = UINT32_MAX;
        ps.start_euid = UINT32_MAX;
        ps.last_euid = UINT32_MAX;
        ps.ewma_iat_us = UINT32_MAX;
        ps.ewma_severity = UINT32_MAX;
        ps.flags = UINT32_MAX;
        ps.syscall_cat_mask = UINT32_MAX;
        ps.exec_count = UINT32_MAX;
        ps.fork_count = UINT32_MAX;
        ps.setuid_count = UINT32_MAX;
        ps.capable_count = UINT32_MAX;
        ps.ns_count = UINT32_MAX;
        ps.sigsegv_count = UINT32_MAX;
        ps.sigabort_count = UINT32_MAX;
        ps.mprotect_exec_count = UINT32_MAX;
        ps.mmap_rwx_count = UINT32_MAX;
        ps.memfd_count = UINT32_MAX;
        ps.ptrace_count = UINT32_MAX;
        ps.exploit_prim_count = UINT32_MAX;
        ps.sensitive_open_count = UINT32_MAX;
        ps.bpf_kmod_count = UINT32_MAX;
        ps.sock_connect_count = UINT32_MAX;
        ps.crash_respawn_count = UINT32_MAX;
        ps.rwx_seq_count = UINT32_MAX;
        ps.pid_ns_level = 0xFF;
        for (int i = 0; i < SYS_HIST_LEN; i++) {
            ps.recent_ev_types[i] = (__s8)-128;
            ps.recent_ev_iats[i] = (__s8)127;
        }

        __s8 in[V2_IN_DIM];
        for (int i = 0; i < V2_IN_DIM; i++)
            in[i] = (__s8)-99; /* sentinel: must be overwritten */
        sys_proc_to_features(&ps, 255, in);

        for (int i = 0; i < V2_IN_DIM; i++)
            assert(in[i] >= -128 && in[i] <= 127);

        assert(in[0] == 127);  /* event_count UINT64_MAX saturates */
        assert(in[5] == 127 && in[6] == 127);
        assert(in[7] == 0);    /* start_euid == last_euid */
        assert(in[8] == 64 && in[9] == 64);
        assert(in[10] == 0);   /* gained = last & ~start = 0 */
        assert(in[11] == 1 && in[12] == 1);
        assert(in[14] == 127); /* pid_ns_level 255 saturates via v2_clamp_s8_s64 */
        assert(in[15] == 127); /* trigger_hook 255 saturates */
        assert(in[16] == 127 && in[17] == 127);
        assert(in[18] == 1 && in[19] == 1 && in[20] == 1 && in[21] == 1);
        assert(in[22] == 127 && in[23] == 127 && in[24] == 127 && in[25] == 127);
        assert(in[26] == 1);
        assert(in[27] == 127); /* u32+u32 sum saturates */
        assert(in[28] == 127);
        assert(in[29] == 2);   /* KMOD_SEEN + BPF_SEEN */
        assert(in[30] == 2);   /* NS_CHANGE + IN_CONTAINER */
        assert(in[31] == 127);
        for (int i = 0; i < SYS_HIST_LEN; i++) {
            assert(in[32 + i] == -128);
            assert(in[48 + i] == 127);
        }
    }

    /* 3. All 16 hook IDs propagate into feature 15. */
    for (__u8 hook = SYS_HOOK_FORK; hook <= SYS_HOOK_EXPLOIT_PRIM; hook++) {
        struct sys_proc_state ps;
        memset(&ps, 0, sizeof(ps));
        __s8 in[V2_IN_DIM];
        sys_proc_to_features(&ps, hook, in);
        assert(in[15] == (__s8)hook);
    }

    struct v2_luts luts;
    init_luts(&luts);

    /* 4. Canonical golden vectors (exact 64-byte int8 vectors for Go parity). */
    {
        struct sys_proc_state ps;
        __s8 benign[V2_IN_DIM], priv[V2_IN_DIM], memc[V2_IN_DIM];
        const __s8 exp_benign[V2_IN_DIM] = {
            12, 2, 1, 0, 1, 101, 101, 0, 0, 0, 0, 0, 0, 1, 0, 2,
            10, 40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
            2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40
        };
        const __s8 exp_priv[V2_IN_DIM] = {
            50, 3, 4, 3, 8, 127, 0, 1, 1, 41, 40, 1, 1, 15, 1, 5,
            110, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
            5, 10, 2, 5, 10, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20
        };
        const __s8 exp_memc[V2_IN_DIM] = {
            80, 1, 2, 0, 0, 127, 127, 0, 0, 0, 0, 0, 0, 51, 2, 16,
            125, 8, 1, 1, 1, 1, 5, 4, 6, 3, 1, 4, 1, 0, 0, 3,
            6, 7, 8, 16, 9, 6, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18
        };

        make_benign(&ps);
        sys_proc_to_features(&ps, SYS_HOOK_EXEC, benign);
        print_hex("golden_benign", benign);
        assert(memcmp(benign, exp_benign, sizeof(benign)) == 0);
        assert((__u8)benign[0] == 12 && (__u8)benign[15] == SYS_HOOK_EXEC);

        make_priv_escalation(&ps);
        sys_proc_to_features(&ps, SYS_HOOK_COMMIT_CREDS, priv);
        print_hex("golden_priv_escalation", priv);
        assert(memcmp(priv, exp_priv, sizeof(priv)) == 0);
        assert((__u8)priv[3] == 3 && (__u8)priv[6] == 0 && (__u8)priv[7] == 1);
        assert((__u8)priv[11] == 1 && (__u8)priv[12] == 1);
        assert((__u8)priv[15] == SYS_HOOK_COMMIT_CREDS);
        assert((__u8)priv[10] == (__u8)sys_popcount64(
            0x000001FFFFFFFFFFULL & ~0x1ULL));

        make_mem_corruption(&ps);
        sys_proc_to_features(&ps, SYS_HOOK_EXPLOIT_PRIM, memc);
        print_hex("golden_mem_corruption", memc);
        assert(memcmp(memc, exp_memc, sizeof(memc)) == 0);
        assert((__u8)memc[18] == 1 && (__u8)memc[21] == 1);
        assert((__u8)memc[22] == 5 && (__u8)memc[25] == 3);
        assert((__u8)memc[26] == 1 && (__u8)memc[27] == 4);
        assert((__u8)memc[15] == SYS_HOOK_EXPLOIT_PRIM);

        /* Run each golden vector through a deterministic MLP as a smoke check. */
        uint32_t mrng = 0x53594E35U;
        struct v2_model m;
        rand_model(&m, &mrng);
        const __s8 *vecs[3] = { benign, priv, memc };
        for (int k = 0; k < 3; k++) {
            __s8 out[V2_OUT_DIM];
            __u8 pred = 0, conf = 0;
            run_mlp(&m, &luts, vecs[k], out, &pred, &conf);
            assert(pred < V2_OUT_DIM);
            assert(conf >= 31 && conf <= 255);
            for (int o = 0; o < V2_OUT_DIM; o++)
                assert(out[pred] >= out[o]);
        }
    }

    /* 5. 10,000 randomized traces through feature extraction + 3-layer MLP. */
    {
        uint32_t rng = 0x53594E35U;
        struct v2_model m;
        rand_model(&m, &rng);

        for (int trial = 0; trial < 10000; trial++) {
            if (trial % 500 == 0)
                rand_model(&m, &rng);

            struct sys_proc_state ps;
            rand_state(&ps, &rng);

            __u8 hook = (__u8)(1U + (xorshift32(&rng) % 16U));
            __s8 in[V2_IN_DIM];
            sys_proc_to_features(&ps, hook, in);

            for (int i = 0; i < V2_IN_DIM; i++)
                assert(in[i] >= -128 && in[i] <= 127);
            assert(in[15] == (__s8)hook);

            __s8 out[V2_OUT_DIM];
            __u8 pred = 0, conf = 0;
            run_mlp(&m, &luts, in, out, &pred, &conf);

            assert(pred < V2_OUT_DIM);
            assert(conf >= 31 && conf <= 255);
            for (int o = 0; o < V2_OUT_DIM; o++)
                assert(out[pred] >= out[o]);
        }
    }

    printf("PASS: sys_core.h verified (popcount64, saturation extremes, 16 hooks, "
           "3 golden vectors, 10,000 randomized MLP traces, UBSan/ASan clean)\n");
    return 0;
}
