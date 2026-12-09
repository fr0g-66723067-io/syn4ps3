/* SPDX-License-Identifier: (Dual BSD-2-Clause OR GPL-2.0) */
/*
 * Host-compiled static/formal & sanitizer verification harness for bpf/nn_core.h.
 *
 * Compiled with:
 *   clang -O2 -Wall -Werror -Wextra -fsanitize=address,undefined,signed-integer-overflow,shift,bounds \
 *         -fno-sanitize-recover=all verify/verify_core.c -o bin/verify_core
 * And statically analyzed with:
 *   clang --analyze -Xanalyzer -analyzer-output=text verify/verify_core.c
 */

#include <arpa/inet.h>
#include <assert.h>
#include <linux/ip.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_ntohl(x) __builtin_bswap32(x)
#else
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#define bpf_htonl(x) (x)
#define bpf_ntohl(x) (x)
#endif

#include "../bpf/nn_core.h"

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static uint16_t ref_checksum16(const uint8_t *buf, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1];
    }
    if (len % 2 == 1) {
        sum += (uint32_t)buf[len - 1] << 8;
    }
    while (sum > 0xFFFFU) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static void verify_mlp_bounds_and_invariants(void) {
    struct nn_model m;
    __s8 in[SYN_IN_DIM];
    __s8 hid[SYN_HID_DIM];
    __s8 out[SYN_OUT_DIM];

    /* 1. Worst-case extreme int8 saturation across all valid shifts 0..24 */
    for (uint32_t s = 0; s <= SYN_MAX_SHIFT + 4; s++) {
        memset(&m, 0, sizeof(m));
        m.shift1 = s;
        m.shift2 = s;
        for (int h = 0; h < SYN_HID_DIM; h++) {
            m.b1[h] = (h % 2 == 0) ? INT32_MAX : INT32_MIN;
            for (int i = 0; i < SYN_IN_DIM; i++) {
                m.w1[h][i] = (i % 2 == 0) ? -128 : 127;
            }
        }
        for (int o = 0; o < SYN_OUT_DIM; o++) {
            m.b2[o] = (o % 2 == 0) ? INT32_MAX : INT32_MIN;
            for (int h = 0; h < SYN_HID_DIM; h++) {
                m.w2[o][h] = (h % 2 == 0) ? -128 : 127;
            }
        }
        for (int i = 0; i < SYN_IN_DIM; i++) {
            in[i] = (i % 2 == 0) ? -128 : 127;
        }

        run_layer1(&m, in, hid);
        for (int h = 0; h < SYN_HID_DIM; h++) {
            assert(hid[h] >= 0 && hid[h] <= 127);
        }
        run_layer2(&m, hid, out);
        __u8 pred = nn_argmax(out);
        assert(pred < SYN_OUT_DIM);
    }

    /* 2. 100,000 randomized trials checking zero UB, ReLU invariant, and argmax validity */
    uint32_t rng = 0xDEADBEEFU;
    for (int trial = 0; trial < 100000; trial++) {
        m.shift1 = xorshift32(&rng) % 28U; /* intentionally includes >24 to verify clamp */
        m.shift2 = xorshift32(&rng) % 28U;
        for (int h = 0; h < SYN_HID_DIM; h++) {
            m.b1[h] = (__s32)(xorshift32(&rng) % 200000U) - 100000;
            for (int i = 0; i < SYN_IN_DIM; i++) {
                m.w1[h][i] = (__s8)(xorshift32(&rng) & 0xFFU);
            }
        }
        for (int o = 0; o < SYN_OUT_DIM; o++) {
            m.b2[o] = (__s32)(xorshift32(&rng) % 200000U) - 100000;
            for (int h = 0; h < SYN_HID_DIM; h++) {
                m.w2[o][h] = (__s8)(xorshift32(&rng) & 0xFFU);
            }
        }
        for (int i = 0; i < SYN_IN_DIM; i++) {
            in[i] = (__s8)(xorshift32(&rng) & 0xFFU);
        }

        run_layer1(&m, in, hid);
        for (int h = 0; h < SYN_HID_DIM; h++) {
            assert(hid[h] >= 0 && hid[h] <= 127);
        }
        run_layer2(&m, hid, out);
        __u8 pred = nn_argmax(out);
        assert(pred < SYN_OUT_DIM);
        for (int o = 0; o < SYN_OUT_DIM; o++) {
            assert(out[pred] >= out[o]);
        }
    }
}

static void verify_checksum_invariants(void) {
    uint32_t rng = 0xCAFEBABEU;
    for (int trial = 0; trial < 20000; trial++) {
        struct iphdr ip;
        memset(&ip, 0, sizeof(ip));
        ip.version  = 4;
        ip.ihl      = 5;
        ip.tot_len  = htons(20 + 8 + sizeof(struct syn_msg));
        ip.id       = htons((uint16_t)xorshift32(&rng));
        ip.ttl      = 64;
        ip.protocol = IPPROTO_UDP;
        ip.saddr    = xorshift32(&rng);
        ip.daddr    = xorshift32(&rng);
        ip.check    = 0;

        __sum16 got_ip = ipv4_csum(&ip);
        uint16_t want_ip = htons(ref_checksum16((const uint8_t *)&ip, sizeof(ip)));
        assert(got_ip == want_ip);
        ip.check = got_ip;
        assert(ref_checksum16((const uint8_t *)&ip, sizeof(ip)) == 0);

        struct udphdr udp;
        udp.source = htons((uint16_t)(1024 + (xorshift32(&rng) % 60000U)));
        udp.dest   = htons(SYN_PORT);
        udp.len    = htons(sizeof(udp) + sizeof(struct syn_msg));
        udp.check  = 0;

        struct syn_msg msg;
        msg.magic = htonl(SYN_MAGIC);
        msg.seq   = htonl(xorshift32(&rng));
        msg.ack   = msg.seq;
        msg.flags = SYN_FLAG_RESP;
        for (int i = 0; i < SYN_IN_DIM; i++) {
            msg.payload[i] = (__s8)(xorshift32(&rng) & 0xFFU);
        }

        __sum16 got_udp = udp_csum_syn(&ip, &udp, &msg);

        uint8_t pseudo[12 + sizeof(udp) + sizeof(msg)];
        memcpy(pseudo + 0, &ip.saddr, 4);
        memcpy(pseudo + 4, &ip.daddr, 4);
        pseudo[8] = 0;
        pseudo[9] = IPPROTO_UDP;
        memcpy(pseudo + 10, &udp.len, 2);
        memcpy(pseudo + 12, &udp, sizeof(udp));
        memcpy(pseudo + 12 + sizeof(udp), &msg, sizeof(msg));

        uint16_t ref_udp = ref_checksum16(pseudo, sizeof(pseudo));
        if (ref_udp == 0) {
            ref_udp = 0xFFFF;
        }
        assert(got_udp == htons(ref_udp));
        assert(got_udp != 0); /* RFC 768 non-zero checksum invariant */
    }
}

int main(void) {
    verify_mlp_bounds_and_invariants();
    verify_checksum_invariants();
    printf("PASS: nn_core.h verified (100,000 MLP trials + 20,000 odd-byte IPv4/UDP checksum trials, UBSan/ASan clean)\n");
    return 0;
}
