/*
 * Host-compiled static/sanitizer verification harness for bpf/v2_core.h
 * (3-layer 64->32->16->8 residual GELU LUT MLP + integer Softmax confidence).
 */

#include <assert.h>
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

#include "../bpf/v2_core.h"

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

int main(void) {
    struct v2_luts luts;
    init_luts(&luts);

    struct v2_model m;
    __s8 in[V2_IN_DIM];
    __s8 h1[V2_H1_DIM];
    __s8 h2[V2_H2_DIM];
    __s8 out[V2_OUT_DIM];
    __u8 pred = 0, conf = 0;

    /* 1. Extreme saturation + all shift values 0..28 (verifies clamp to V2_MAX_SHIFT) */
    for (uint32_t s = 0; s <= V2_MAX_SHIFT + 4; s++) {
        memset(&m, 0, sizeof(m));
        m.shift1 = s;
        m.shift2 = s;
        m.shift3 = s;
        m.flags  = V2_MFLAG_GELU_LUT | V2_MFLAG_RESIDUAL;
        for (int h = 0; h < V2_H1_DIM; h++) {
            m.b1[h] = (h % 2 == 0) ? 500000 : -500000;
            for (int i = 0; i < V2_IN_DIM; i++)
                m.w1[h][i] = (i % 2 == 0) ? -128 : 127;
        }
        for (int j = 0; j < V2_H2_DIM; j++) {
            m.b2[j] = (j % 2 == 0) ? 500000 : -500000;
            for (int h = 0; h < V2_H1_DIM; h++)
                m.w2[j][h] = (h % 2 == 0) ? -128 : 127;
        }
        for (int o = 0; o < V2_OUT_DIM; o++) {
            m.b3[o] = (o % 2 == 0) ? 500000 : -500000;
            for (int j = 0; j < V2_H2_DIM; j++)
                m.w3[o][j] = (j % 2 == 0) ? -128 : 127;
        }
        for (int i = 0; i < V2_IN_DIM; i++)
            in[i] = (i % 2 == 0) ? -128 : 127;

        for (uint32_t h = 0; h < V2_H1_DIM; h++)
            h1[h] = v2_eval_l1_neuron(&m, &luts, in, h);
        for (uint32_t j = 0; j < V2_H2_DIM; j++)
            h2[j] = v2_eval_l2_neuron(&m, &luts, h1, j);
        v2_eval_l3_and_softmax(&m, &luts, h2, out, &pred, &conf);

        assert(pred < V2_OUT_DIM);
        assert(conf >= 31 && conf <= 255); /* 8 classes -> min uniform softmax is ~255/8 = 31 */
        for (int o = 0; o < V2_OUT_DIM; o++)
            assert(out[pred] >= out[o]);
    }

    /* 2. 10,000 randomized full 3-layer trials (26.88M MACs under UBSan/ASan) */
    uint32_t rng = 0x53594E35U;
    for (int trial = 0; trial < 10000; trial++) {
        m.shift1 = xorshift32(&rng) % 28U;
        m.shift2 = xorshift32(&rng) % 28U;
        m.shift3 = xorshift32(&rng) % 28U;
        m.flags  = xorshift32(&rng) & 3U;

        for (int h = 0; h < V2_H1_DIM; h++) {
            m.b1[h] = (__s32)(xorshift32(&rng) % 200000U) - 100000;
            for (int i = 0; i < V2_IN_DIM; i++)
                m.w1[h][i] = (__s8)(xorshift32(&rng) & 0xFFU);
        }
        for (int j = 0; j < V2_H2_DIM; j++) {
            m.b2[j] = (__s32)(xorshift32(&rng) % 200000U) - 100000;
            for (int h = 0; h < V2_H1_DIM; h++)
                m.w2[j][h] = (__s8)(xorshift32(&rng) & 0xFFU);
        }
        for (int o = 0; o < V2_OUT_DIM; o++) {
            m.b3[o] = (__s32)(xorshift32(&rng) % 200000U) - 100000;
            for (int j = 0; j < V2_H2_DIM; j++)
                m.w3[o][j] = (__s8)(xorshift32(&rng) & 0xFFU);
        }
        for (int i = 0; i < V2_IN_DIM; i++)
            in[i] = (__s8)(xorshift32(&rng) & 0xFFU);

        for (uint32_t h = 0; h < V2_H1_DIM; h++)
            h1[h] = v2_eval_l1_neuron(&m, &luts, in, h);
        for (uint32_t j = 0; j < V2_H2_DIM; j++)
            h2[j] = v2_eval_l2_neuron(&m, &luts, h1, j);
        v2_eval_l3_and_softmax(&m, &luts, h2, out, &pred, &conf);

        assert(pred < V2_OUT_DIM);
        for (int o = 0; o < V2_OUT_DIM; o++)
            assert(out[pred] >= out[o]);
    }

    /* 3. Verify full-frame (256-byte) SipHash-2-4 (determinism + tail-byte avalanche) */
    __u64 k0 = 0x0706050403020100ULL;
    __u64 k1 = 0x0f0e0d0c0b0a0908ULL;
    __u8 msg256[256];
    for (int i = 0; i < 256; i++)
        msg256[i] = (__u8)i;
    __u64 tag1 = v2_siphash24_256(k0, k1, msg256);
    __u64 tag2 = v2_siphash24_256(k0, k1, msg256);
    assert(tag1 == tag2);
    msg256[255] ^= 0x01; /* flip last operand byte -> must invalidate MAC */
    __u64 tag_tampered = v2_siphash24_256(k0, k1, msg256);
    assert(tag1 != tag_tampered);

    /* Verify 32-byte XDP_TX reply MAC helper */
    __u8 msg32[32];
    for (int i = 0; i < 32; i++)
        msg32[i] = (__u8)(i * 3 + 7);
    __u64 r1 = v2_siphash24_32(k0, k1, msg32);
    msg32[31] ^= 0x01;
    __u64 r2 = v2_siphash24_32(k0, k1, msg32);
    assert(r1 != r2);

    printf("PASS: v2_core.h verified (10,000 x 3-layer residual GELU/Softmax trials = 26.88M MACs + 256B/32B SipHash-2-4, UBSan/ASan clean)\n");
    return 0;
}
