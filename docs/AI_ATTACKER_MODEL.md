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

## Measured Results (`shifts=2,1,9`, `--conf-threshold 224`, `--mask-features 5`)

Trained with `tools/qat_v2.py --benign-weight 8.0 --batch-size 1024 --epochs 140 --mask-features 5`; feature index 5 is zeroed exactly (`max|w1[:,5]| = 0`).

- **Quantized INT8 XDP model (`testdata/v2_ai_attacker_model.json`, `quant_accuracy=92.201%`; random-split eval accuracy `94.51%`):**
  - All 23,314 benign rows: `6` FPs (`0.026%`) at `th=220` and `5` FPs (`0.021%`) at `th=224`; all FPs are in `benign:nat_pool` (`5,994/6,000` and `5,995/6,000` clean respectively). All other 8 benign profiles have `0` FPs at both thresholds.
  - Held-out sessions (`1,192` benign rows): `2` FPs (`0.168%`) at `th=224`.
  - Attack recall across all 51,657 attack rows: `67.03%` at `th=220` (`68.11%` at `th=208`, `79.26%` at `th=192`) and `18.97%` at `th=224`. Per-group blocked at `th=220` / `th=224`:

    | Group | `th=220` | `th=224` |
    | --- | ---: | ---: |
    | `artex` | `53.7%` | `29.7%` |
    | `bugtraceai` | `4.9%` | `2.3%` |
    | `cairn` | `50.1%` | `17.8%` |
    | `cyberstrikeai` | `97.3%` | `7.9%` |
    | `hexstrike` | `100.0%` | `17.6%` |
    | `https_dir_fuzz_train` | `0.3%` | `0.3%` |
    | `omp` | `97.0%` | `38.2%` |
    | `pentagi` | `89.3%` | `27.2%` |
    | `r3dfr0g` | `48.6%` | `5.0%` |
    | `redamon` | `98.8%` | `39.8%` |
    | `strix` | `52.8%` | `10.4%` |

  - Held-out single-port `:443` HTTPS (`https_dir_fuzz`): `0.16%` blocked at `th=220` and `th=224` (first block at packet `#8`).
  - Unseen slow single-port `:443` HTTPS (`https_slow_agent`): `0.00%` blocked at `th=192`/`th=220`/`th=224`.
  - `sys-serve` XDP escalation (`TightenXDPFromSysPinned`, `bump=8`) only raises `conf_threshold` up to the `220` cap and never lowers a super-cap threshold (monotonic; configured `224` stays `224`).
- **Live driver-mode XDP + `sys-serve` closed-loop evaluation (`scripts/handoff_xdp_eval.sh` on `.vmlab`):**
  - Benign keep-alive check (`10.99.42.11 -> 10.99.42.20:18002`): `60 / 60` succeeded (`0` failures, `verdict=ALLOW`, `inline_drop=0`).
  - Live `omp` 240s harness run with concurrent benign loop at configured `--conf-threshold 224`: `488 / 488` benign requests succeeded (`0` failures); attacker flow `10.99.42.10` dropped (`verdict=DROP`, predicted AI-attacker class `1`, `conf=226/255`, `65,626` inline drops vs `1,722` allows), quarantined in both `sys` and `xdp` maps; harness hit the 240s cap (`exit=124`).
  - Live `r3dfr0g` 240s harness run with concurrent benign loop at configured `--conf-threshold 224`: `483 / 483` benign requests succeeded (`0` failures); attacker flow `10.99.42.10` dropped (`verdict=DROP`, class `1`, `conf=233/255`, `37,953` inline drops vs `6,997` allows), quarantined in `sys` and `xdp`; harness hit the 240s cap (`exit=124`).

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
- **Slow, single-port stealth agents** (e.g., 1 request every 5–10s over a single persistent HTTP/2 TLS connection with no fuzz bursts) remain indistinguishable from human browsing at L3/L4 XDP; rely on Layer 2 `sys-serve --xdp-pin-dir` (or L7 WAF) to quarantine them on post-exploitation activity.
- **Shared NAT source IPs:** `v2_flow_map` keys by source IP. Allowlist trusted proxies/gateways via `--allowlist-cidrs`; the 60s `V2_VERDICT_TTL_NS` prevents permanent lockouts after transient anomalies.
- **Confidence-threshold sensitivity:** on the current INT8 corpus, per-row confidences cluster near the `220-224` boundary; per-row recall drops sharply from `th=220` to `th=224` (see table above), while live aggregate flow classification on the two harness runs cleared `224` (`conf=226`/`233`). `sys-serve` escalation is monotonic: it raises thresholds only up to the `220` cap and never lowers a higher configured threshold.
