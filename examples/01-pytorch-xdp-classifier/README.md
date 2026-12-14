# Example 01: PyTorch to XDP Inline Anomaly/DDoS Classifier

Trains a real `64 -> 32 -> 16 -> 8` residual GELU MLP in PyTorch matching `bpf/v2_core.h`, exports its `state_dict` via `tools/export_weights.py`, quantizes it to bit-exact `int8`/`int32` XDP weights via `syn4ps3 v2-quantize`, and scores live raw float telemetry over `"SYN5"` UDP using `pkg/syn4ps3` (`BatchInferV2` + `PolicyEnforceV2`).

## Quick Run (Any OS, Unprivileged)

```bash
# One-time setup from repo root
make build
make python-env

# Run the complete pipeline (PyTorch train -> export -> v2-quantize -> Go SDK scoring)
./examples/01-pytorch-xdp-classifier/run.sh
```

## Swap in Real Linux XDP (Zero Code Changes)

By default `main.go` hosts an in-process unprivileged `syn4ps3.ListenV2UDP` server so the example runs identically on Linux, macOS, and Windows. To target a live Linux kernel XDP data plane instead, pass `--addr`:

```bash
# Terminal 1 (Linux with CAP_BPF + CAP_NET_ADMIN):
sudo ./bin/syn4ps3 v2-serve \
  --iface eth0 --mode driver \
  --model0 /tmp/syn4ps3-ex01/model_xdp.json \
  --policy-mask 0x06 --auth-key-file /etc/syn4ps3/swarm.key

# Terminal 2 (any host with route to eth0):
go run ./examples/01-pytorch-xdp-classifier \
  --addr 10.99.4.2:9998 \
  --model /tmp/syn4ps3-ex01/model_xdp.json \
  --scaler /tmp/syn4ps3-ex01/scaler.json \
  --csv /tmp/syn4ps3-ex01/calib.csv
```

Or target the standalone unprivileged CLI server:

```bash
./bin/syn4ps3 v2-serve-udp --listen 127.0.0.1:19998 \
  --model0 /tmp/syn4ps3-ex01/model_xdp.json --policy-mask 0x06 --insecure-dev-key
```
