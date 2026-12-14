# Example 04: End-to-End PCAPNG -> PyTorch QAT -> XDP Defense + Prometheus Metrics

Demonstrates the complete real-traffic ML deployment loop from packet capture to inline defense and live observability:

1. **Generate Capture (`gen_pcapng.py`)**: emits a PCAPNG (`.pcapng`) capture containing 24 labeled network flows (`benign_web`, `burst_ddos`, `port_scan`).
2. **Extract Kernel-Exact Features (`syn4ps3 v2-extract-pcap`)**: parses `.pcapng` using the exact EWMA and 16-packet rolling-window math of `bpf/xdp_v2.c` (`v2_track_live_flow` + `v2_flow_to_features`).
3. **Quantization-Aware Training (`tools/qat_v2.py`)**: trains a `64 -> 32 -> 16 -> 8` residual GELU MLP in PyTorch with Straight-Through Estimator (STE) symmetric `int8` fake-quantization.
4. **Export & Quantize (`tools/export_weights.py` + `syn4ps3 v2-quantize`)**: converts `qat_v2.pt` into a bit-exact XDP model JSON with calibration parity metrics.
5. **Serve, Score & Scrape (`v2-serve-udp --metrics-listen` + `pkg/syn4ps3`)**: serves the model over `"SYN5"` UDP, verifies 4x batched inference + `PolicyEnforceV2` drops on `burst_ddos`/`port_scan`, and scrapes live Prometheus `/metrics`.

## Quick Run (Any OS, Unprivileged)

```bash
make build
make python-env
./examples/04-pcap-to-xdp-defense/run.sh
```

## Deploy to Real Linux XDP

Replace `syn4ps3 v2-serve-udp` with `sudo ./bin/syn4ps3 v2-serve --iface eth0 --mode driver --model0 <model_xdp.json> --inline-enforce --policy-mask 0x06 --auth-key-file /etc/syn4ps3/swarm.key --metrics-listen 127.0.0.1:9108` (or use `deploy/systemd/syn4ps3-v2.service`), then pass `--addr` and `--metrics-url` to `main.go`.
