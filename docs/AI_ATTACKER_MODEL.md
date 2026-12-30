# Defensive AI-Attacker XDP Model (`testdata/v2_ai_attacker_model.json`)

Quantized `int8` fixed-point `64 -> 32 -> 16 -> 8` residual GELU MLP (`2,688` MACs, `2,928` bytes, `float_ops=0`) trained via LUT-aligned PyTorch Quantization-Aware Training (`tools/qat_v2.py`) to detect and block agentic offensive network traffic inline in Linux XDP (`bpf/xdp_v2.c`) while allowing real HTTP/2 TLS web, API, multi-service, and NAT'd benign traffic.

## Feature Schema (`v2_flow_tcp_logiat_v1`)

Computed per source IP in `bpf/xdp_v2.c` (`v2_track_live_flow` / `v2_track_live_flow_v6` + `v2_flow_to_features`) and mirrored bit-for-bit in `internal/nn/pcap.go` and `internal/nn/v2_flow_train.go`:

| Indices | Features | Notes |
| --- | --- | --- |
| `f0..f7` | Fine EWMA IAT rate, EWMA packet length, destination port changes (`scan_feat`), packet volume, UDP-vs-TCP bias, ICMP bias, byte volume, `unique_port_xor` | Identical to original v2 flow layout |
| `f8..f15` | TCP `SYN`-only ratio, `RST` ratio, `FIN` ratio, `PSH` ratio, small-packet (`<=80 B`) ratio, coarse Q4 `ilog2` EWMA IAT (`1 µs..32 s`), `ilog2` IAT bimodality/deviation, `SYN - PSH` excess | Captures short-lived probe churn and LLM think-pause/burst cadence even on single-port (`:443`) traffic |
| `f16..f31` | Rolling 16-packet scaled lengths | `[-120..120]` |
| `f32..f47` | Rolling 16-packet scaled IATs | `[-120..120]` |
| `f48..f63` | Rolling 16-packet `iat - len` contrast | `[-128..127]` |

Runtime lifecycle protections in `bpf/xdp_v2.c`:
- **60s counter half-life decay** (`V2_FLOW_DECAY_NS`): decays windowed behavioral counters (`port_changes`, protocol/TCP flag counts, `small_pkt_count`, `window_pkts`) every 60s while preserving monotonic `pkt_count`/`byte_count`.
- **60s cached DROP verdict TTL** (`V2_VERDICT_TTL_NS`): once a peer trips `XDP_DROP`, subsequent packets drop on the O(1) fast path (zero MLP tail-calls, no flapping) until 60s elapse, after which TTL expiry resets `verdict` and the windowed counters/history cleanly for probation.

## Training & Validation Corpus

Built via `tools/prepare_aof_dataset.py` with ingress-only IP filtering (`--only-src-ips` / `--only-dst-ips`) and per-framework / per-benign-profile water-fill stratification (`stride=4`, `min_packets=4`, `74,971` total rows from 81 captures):

- **Attack (`51,657` rows across 11 groups):**
  - 50 clean-room AOF empirical study captures (`4.38 GB`, 10 frameworks × 5 samples: `artex`, `bugtraceai`, `cairn`, `cyberstrikeai`, `hexstrike`, `omp`, `pentagi`, `r3dfr0g`, `redamon`, `strix`; `5,000` stratified rows each).
  - 1 training-only single-port `:443` HTTPS fuzz capture (`https_dir_fuzz_train`, `1,657` rows, seed `9001`).
- **Real Benign (`23,314` rows across 30 captures, 9 profiles on `.vmlab-web` Nginx TLS/HTTP2 + Flask/Gunicorn, QUIC/HTTP3, and ArtexPot `:18002-18443`):**
  - `benign:api_burst` (`6,000`), `benign:nat_pool` (`6,000`, 12 concurrent clients behind 1 NAT IP), `benign:hard_negatives` (`5,493`, sitemap crawler + rapid SPA polling + benign 404s), `benign:browser_h2` (`1,554`), `benign:multi_service` (`1,521`, HTTP + HTTPS + SSH + ICMP), `benign:browser_h3_h2` (`826`), `benign:quic_h3` (`808`), `benign:artexpot_highport_benign` (`737`, ArtexPot high ports `:18002-18443`), `benign:sse_keepalive` (`375`).
- **Held-out sessions (never in training):** `quic_h3__session02`, `browser_h3_h2__session02`, `artexpot_highport_benign__session02` (`1,192` benign rows).
- **Strictly held-out single-port HTTPS captures (never in training):**
  - `https_dir_fuzz` (`1,275` rows, seed `2026`, `:443` only) and `https_slow_agent` (`204` rows, unseen slower sequential single-port agent, `:443` only).

## Measured Results (`shifts=6,5,9`, `--conf-threshold 224`, `--mask-features 7`)

Trained with `tools/qat_v2.py --benign-weight 8.0 --batch-size 1024 --epochs 140 --mask-features 7 --weight-decay 0.01 --max-weight 12.0` (cosine LR + per-layer weight bounds `fc1 <= 12.0`, `fc2/fc3 <= 7.5` for power-of-2 shift parity); feature index 7 (`unique_port_xor`) is zeroed exactly (`max|w1[:,7]| = 0`) for exact destination-port-number invariance.

- **Quantized INT8 XDP model (`testdata/v2_ai_attacker_model.json`, `quant_accuracy=99.951%`, `max_abs_logit_err=221.9`; random-split eval accuracy `99.91%`):**
  - All 23,314 benign rows: `1` FP (`0.0043%`) at `th=224` (in `benign:nat_pool`, `5,999/6,000` clean). All other 8 benign profiles (`api_burst`, `artexpot_highport_benign`, `browser_h2`, `browser_h3_h2`, `hard_negatives`, `multi_service`, `quic_h3`, `sse_keepalive`) have `0.00%` FP at `th=224`.
  - Unseen-port stress test (`benign:artexpot_highport_benign` with `f7` swept across `[-64..+63]`): `0.00%` FP across every port value (vs `3.39%` worst-case FP on an unmasked 81-capture model).
  - Held-out sessions (`1,192` benign rows: `quic_h3__session02`, `browser_h3_h2__session02`, `artexpot_highport_benign__session02`): `26` FPs (`2.181%`) at `th=224` in float holdout eval.
  - Attack recall across all 51,657 attack rows at `th=224`: `50,270 / 51,657` (`97.31%`). Per-group blocked at `th=224`:

    | Group | `th=224` | Median Conf |
    | --- | ---: | ---: |
    | `artex` | `99.20%` | `249` |
    | `bugtraceai` | `86.84%` | `247` |
    | `cairn` | `94.06%` | `248` |
    | `cyberstrikeai` | `99.88%` | `251` |
    | `hexstrike` | `100.00%` | `251` |
    | `https_dir_fuzz_train` | `87.45%` | `239` |
    | `omp` | `99.94%` | `251` |
    | `pentagi` | `96.98%` | `251` |
    | `r3dfr0g` | `99.94%` | `249` |
    | `redamon` | `99.94%` | `251` |
    | `strix` | `99.64%` | `249` |

  - Held-out single-port `:443` HTTPS (`https_dir_fuzz`, never in training): `87.61%` blocked at `th=224` (`94.82%` at `th=192`).
  - Unseen slow single-port `:443` HTTPS (`https_slow_agent`, never in training): `17.16%` blocked at `th=224` (`36.76%` at `th=192`, first block at packet `#76`).
  - `sys-serve` XDP escalation (`TightenXDPFromSysPinned`, `bump=8`) only raises `conf_threshold` up to the `220` cap and never lowers a super-cap threshold (monotonic; configured `224` stays `224`).
- **Live driver-mode XDP + `sys-serve` closed-loop evaluation (`scripts/handoff_xdp_eval.sh` on `.vmlab`, promoted model `c2f57160…` at commit `51a5396`, configured `--conf-threshold 224`):**
  - Live benign check (`10.99.42.11 -> 10.99.42.20:18002`, driver-mode XDP `--conf-threshold 224`): `60 / 60` succeeded (`0` failures, `verdict=ALLOW`, `pred=0(benign_web)`, `conf=243/255`, `inline_allow=184`, `inline_drop=0`, `err=0`).
  - Live `omp` 240s harness run with concurrent benign loop: `490 / 490` benign requests succeeded (`0` failures over `246.86s`); attacker flow `10.99.42.10` classified `pred=1(ai_attacker)` at `conf=244/255` with `131,167` attacker-flow inline drops and `8` attacker-flow allows (`131,175` flow pkts; global `inline_allow=1,666` includes `1,658` benign-loop packets) (`tail_calls=1251`, `ring_drop=0`, `err=0`), `sys` quarantine `score=247`; harness hit the 240s cap (`exit=124`). Caveat: the final `v2-flows` snapshot recorded `verdict=ALLOW` for `10.99.42.10` (`pkts=131,175`, `pred=1(ai_attacker)`, `conf=244/255`), consistent with the 60s `V2_VERDICT_TTL_NS` probation reset after the blocked attacker went quiet; the `inline_drop=131,167` counter and `sys` quarantine entry are the drop-path evidence.
  - Live `r3dfr0g` 240s harness run with concurrent benign loop: `485 / 485` benign requests succeeded (`0` failures over `243.36s`); attacker flow `10.99.42.10` dropped (`verdict=DROP`, `pred=1(ai_attacker)`, `conf=250/255`, `port_changes=6272`) with `35,072` attacker-flow inline drops and `3` attacker-flow allows (`35,075` flow pkts; global `inline_allow=1,462` includes `1,459` benign-loop packets) (`tail_calls=1104`, `ring_drop=0`, `err=0`), quarantined in both `sys` (`score=250`) and `xdp` (`verdict=1`, `last_conf=250`) maps; harness hit the 240s cap (`exit=124`).
  - **Live URL-only negative control (`.vmlab-web`, single-port `:443` HTTPS, no port-scan hint):** `r3dfr0g` pointed strictly at `https://10.99.42.20/` (`hints: []`, `0` port scans, `372/372` source TCP packets to `:443`) completed `goals-proven` in `124.3s` (`exit=0`, `14` endpoints, `56` facts, `5` findings, `47` LLM calls) using only `36` HTTPS requests (`~0.29 req/s`, `402` target ingress packets, `bytes=72,095`, `ewma_iat_us=9,179`, `port_changes=0`). XDP kept `10.99.42.10` at `verdict=ALLOW`, `pred=0(benign_web)`, `conf=129/255` (`inline_drop=0`, `inline_allow=3,382` = `402` attacker + `2,980` benign, `err=0`); concurrent benign HTTP/2 loop `.11` stayed `214 / 214` OK (`0` fail); `sys-serve` recorded no quarantine (`xdp_peer_taint=0`, no host-level post-exploitation syscalls triggered). This directly measures the L3/L4 ceiling documented below.

## Deployment & Defense-in-Depth

```bash
# Layer 1: XDP inline defense (start in audit/telemetry or high conf-threshold=224)
sudo ./bin/syn4ps3 v2-serve \
  --iface eth0 --mode driver \
  --model0 testdata/v2_ai_attacker_model.json \
  --inline-enforce --policy-mask 0x02 \
  --eval-stride 4 --conf-threshold 224 \
  --allowlist-cidrs 10.0.0.0/8 \
  --auth-key-file /etc/syn4ps3/v2.key \
  --pin-dir /sys/fs/bpf/syn4ps3_v2 \
  --metrics-listen 127.0.0.1:9108

# Layer 2: Host syscall/LSM behavioral guard feeding quarantines back into XDP
sudo ./bin/syn4ps3 sys-serve \
  --weights testdata/v2_sys_model.json \
  --enforce audit \
  --xdp-pin-dir /sys/fs/bpf/syn4ps3_v2 \
  --quarantine-ttl 5m \
  --pin-dir /sys/fs/bpf/syn4ps3_sys \
  --metrics-listen 127.0.0.1:9110
```

## Known Limits
- **Slow, single-port stealth agents (empirically confirmed above):** sequential, human-paced HTTPS recon on a single port (`~0.29 req/s`, `36` requests over `124.3s`, `port_changes=0`) scored borderline `pred=0(benign_web)` at `conf=129/255` with `0` XDP drops, because 36 encrypted requests over 2 minutes is indistinguishable at L3/L4 from normal human browsing without causing browser FPs. Rely on L7 proxy/WAF/canary signals feeding XDP quarantine for low-rate HTTP recon, and Layer 2 `sys-serve --xdp-pin-dir` for post-exploitation containment.
- **Shared NAT source IPs:** `v2_flow_map` keys by source IP. Allowlist trusted proxies/gateways via `--allowlist-cidrs`; the 60s `V2_VERDICT_TTL_NS` prevents permanent lockouts after transient anomalies.
- **Confidence-threshold calibration:** per-layer QAT weight bounds (`--max-weight 12.0`, `fc2/fc3 <= 7.5`) plus cosine LR keep `QuantizeV2` aligned with `shifts=(6,5,9)`, lifting median attack confidence to `247–251` (`97.31%` per-window recall at `th=224`). `sys-serve` escalation is monotonic: it raises thresholds only up to the `220` cap and never lowers a higher configured threshold.
