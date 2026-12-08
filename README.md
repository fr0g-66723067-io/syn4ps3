# syn4ps3

CPU-only Linux eBPF XDP + Go prototype that exchanges packed 29-byte binary frames over IPv4 UDP (`:9999`), runs a quantized fixed-point 2-layer MLP (`16 -> 8 -> 4`, zero floating-point ops) directly inside the XDP hook, and returns the 4-byte inference output in place via `XDP_TX`.

## Architecture

- **Kernel space ([bpf/xdp_nn.c](bpf/xdp_nn.c), [bpf/bpf_compat.h](bpf/bpf_compat.h))**:
  - Intercepts IPv4 UDP packets on port `9999` with strict verifier bounds checks; passes all other traffic (`XDP_PASS`).
  - Packed 29-byte wire frame: `magic (u32 BE = "SYN4")`, `seq (u32 BE)`, `ack (u32 BE)`, `flags (u8)`, `payload (int8[16])`.
  - Hybrid idempotent deduplication in `dedup_map` (`BPF_MAP_TYPE_HASH`, keyed by source IPv4): drops stale `seq < last_seq` (`XDP_DROP`), replays cached 4-byte output without re-running inference on `seq == last_seq`, and evaluates + records on `seq > last_seq`.
  - Fixed-point 2-layer MLP (`16 -> 8 -> 4`): `int8` inputs/weights, `int32` accumulators, arithmetic bit-shift scaling, integer ReLU, and `int8` saturation. Weights, biases, and shift configs live in `BPF_MAP_TYPE_ARRAY` maps for live userspace hot-swapping.
  - Writes the 4-byte inference output into `payload[0..3]` (zeroing `payload[4..15]`), sets `ack = seq` and `flags = FLAG_RESP`, swaps Ethernet/IPv4/UDP headers in place, recomputes IPv4 and full UDP checksums, and returns `XDP_TX`.
- **Userspace control plane ([cmd/syn4ps3/main.go](cmd/syn4ps3/main.go), [internal/bpf/loader.go](internal/bpf/loader.go), [internal/client/client.go](internal/client/client.go))**:
  - Compiles and embeds the eBPF object via `cilium/ebpf` + `bpf2go`.
  - `serve`: attaches XDP (`generic` default, `driver` or `auto` optional), populates weight/bias maps, and pins maps for live hot-swap/stats.
  - `swap`: hot-swaps `BPF_MAP_TYPE_ARRAY` weights/biases/shifts while XDP stays attached.
  - `send`: stop-and-wait UDP reliability client with monotonic `seq`, `ack == seq` matching, per-attempt timeout, retransmission up to `--retries`, and optional bit-exact parity verification against the Go reference MLP ([internal/nn/mlp.go](internal/nn/mlp.go)).
  - `stats`: reads aggregated per-CPU counters and peer dedup state.

## Build & Verify

```bash
make build      # bpf2go compile + Go binary -> bin/syn4ps3
make test       # unprivileged Go unit tests (-race)
make test-e2e   # sudo ./scripts/test_netns.sh (2 netns + veth pair)
```
