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

Built via `tools/prepare_aof_dataset.py` with ingress-only IP filtering (`--only-src-ips` / `--only-dst-ips`) and per-framework / per-benign-profile water-fill stratification (`stride=4`, `min_packets=4`, `72,600` total rows):

- **Attack (`51,657` rows across 11 groups):**
  - 50 clean-room AOF empirical study captures (`4.38 GB`, 10 frameworks × 5 samples: `artex`, `bugtraceai`, `cairn`, `cyberstrikeai`, `hexstrike`, `omp`, `pentagi`, `r3dfr0g`, `redamon`, `strix`; `5,000` stratified rows each).
  - 1 training-only single-port `:443` HTTPS fuzz capture (`https_dir_fuzz_train`, `1,657` rows, seed `9001`).
- **Real Benign (`20,943` rows across 24 captures, 6 profiles × 4 sessions on `.vmlab-web` Nginx TLS/HTTP2 + Flask/Gunicorn):**
  - `benign:api_burst` (`6,000`), `benign:nat_pool` (`6,000`, 12 concurrent clients behind 1 NAT IP), `benign:hard_negatives` (`5,493`, sitemap crawler + rapid SPA polling + benign 404s), `benign:browser_h2` (`1,554`), `benign:multi_service` (`1,521`, HTTP + HTTPS + SSH + ICMP), `benign:sse_keepalive` (`375`).
- **Strictly held-out single-port HTTPS captures (never in training):**
  - `https_dir_fuzz` (`1,275` rows, seed `2026`, `:443` only) and `https_slow_agent` (`204` rows, unseen slower sequential single-port agent, `:443` only).

## Measured Results (`shifts=4,4,9`, `--conf-threshold 224`)

- **11-fold Leave-One-Framework-Out (LOFO) QAT (`--benign-weight 8.0`):** `0.00%` (`0 / 10,615`) held-out benign FP across all 11 folds at `th=192` and `th=224`; unseen AOF framework recall `91.66%–100.00%` (`cairn 91.66%`, `bugtraceai 94.60%`, remaining 8 frameworks `99.64%–100.00%`).
- **Quantized INT8 XDP model (`testdata/v2_ai_attacker_model.json`, `quant_accuracy=99.74%`):**
  - All 6 benign profiles: `0.00%` FP on 5/6 profiles (`api_burst`, `browser_h2`, `hard_negatives`, `nat_pool`, `sse_keepalive`) and `0.07%` (`1/1,521`) on `multi_service` (`0.0048%` overall).
  - All 10 AOF frameworks: `98.12%–100.00%` blocked at `th=224`.
  - Held-out single-port `:443` HTTPS (`https_dir_fuzz`): `89.10%` blocked at `th=224` (first block at packet `#40`).
  - Unseen slow single-port `:443` HTTPS (`https_slow_agent`): `12.25%` blocked at `th=224` (first block at packet `#136`).
- **Live driver-mode XDP + `sys-serve` closed-loop verification (`scripts/verify_vmlab_web_live.sh` on `.vmlab-web`):**
  - 5 concurrent benign HTTP/2 IPs (`10.99.42.11..15`): **`377 / 377` multi-request batches succeeded (`0` failures)** (`verdict=ALLOW`, `errors=0`).
  - Live mixed recon+web attacker (`10.99.42.10`): **`0` HTTP requests succeeded**, autonomously dropped at XDP (`verdict=DROP`, `conf=226/255`).
  - Live single-port `:443` HTTPS fuzzer (`10.99.42.16`, `port_changes=0`): autonomously dropped at XDP (`verdict=DROP`, `conf=233/255`).
  - Layer 2 closed loop (`sys-serve --xdp-pin-dir`): XDP drops synced automatically into `sys_suspect_peer_map`; `sys-quarantine --add 10.99.42.17 --target both` dropped live HTTPS from `.17`, and `--remove` restored connectivity immediately.
  - 60s TTL recovery: after 62s silence, `.10` auto-recovered cleanly to HTTP `200 OK`.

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
