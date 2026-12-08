# syn4ps3

CPU-only Linux eBPF XDP + Go prototype that exchanges packed 29-byte binary frames over IPv4 UDP (`:9999`), runs a quantized fixed-point 2-layer MLP (`16 -> 8 -> 4`, zero floating-point ops) directly inside XDP hooks, and returns the 4-byte inference output in place via `XDP_TX` (or chained across two nodes via `bpf_redirect`).

## Architecture

- **Kernel space ([bpf/xdp_nn.c](bpf/xdp_nn.c), [bpf/bpf_compat.h](bpf/bpf_compat.h))**:
  - **Wire protocol**: 29-byte packed frame (`magic="SYN4"`, `seq`, `ack`, `flags`, `int8[16]` payload); strict verifier bounds checks; non-matching traffic passes via `XDP_PASS`.
  - **Atomic double-buffered weight hot-swap**: full 216-byte model (`W1`, `B1`, `W2`, `B2`, `shift1`, `shift2`) stored in a 2-slot `BPF_MAP_TYPE_ARRAY` (`model_map`) indexed by `active_map[0]` — userspace writes the inactive slot then flips the active slot in one atomic update (zero torn reads, 2 lookups per packet).
  - **Hardened hybrid deduplication**: `dedup_map` (`BPF_MAP_TYPE_HASH`, keyed by composite `(src_ip, src_port)`) with RFC 1982 signed 32-bit sequence wraparound: stale duplicates (`diff < 0`) are dropped (`XDP_DROP`), exact repeats (`diff == 0`) replay the cached 4-byte output without re-running inference (`XDP_TX`), and newer sequences evaluate + update state.
  - **Chained two-node XDP inference**: `xdp_stage1_in_prog` runs Layer 1 (`16 -> 8` + ReLU) on Node A and `bpf_redirect`s the 8-byte hidden tensor + client endpoint to Node B; `xdp_stage2_prog` runs Layer 2 (`8 -> 4`) on Node B and returns via `XDP_TX`; `xdp_stage1_out_prog` redirects the final `SYN_FLAG_RESP` straight back to the client — zero userspace or host stack traversal on either node.
  - **Native driver-mode veth stub**: `xdp_pass_prog` (`syn4ps3 stub`) enables native `XDPDriverMode` `XDP_TX` / `bpf_redirect` across Linux `veth` pairs.
- **Userspace control plane & tooling ([cmd/syn4ps3/main.go](cmd/syn4ps3/main.go))**:
  - `serve` / `serve-stage1` / `serve-stage2`: load embedded `bpf2go` objects, populate `model_map`, attach XDP (`driver`, `generic`, `auto`), and pin maps.
  - `stub`: attach minimal `XDP_PASS` stub to peer `veth` for native driver-mode XDP.
  - `serve-udp`: pure-Go userspace UDP baseline server implementing the identical wire protocol & fixed-point MLP.
  - `swap`: atomic double-buffered hot-swap of pinned `model_map` / `active_map`.
  - `train`: deterministic CPU-only trainer + power-of-2 symmetric INT8 post-training quantizer for a 4-class telemetry classifier (`benign_web`, `burst_ddos`, `port_scan`, `exfil_tunnel`).
  - `send` / `bench` / `stats`: reliable stop-and-wait UDP client (`ack == seq`, timeout + retry, wraparound-safe), multi-worker latency/PPS benchmark, and per-CPU kernel stats reader.

## Build, Test & Benchmark

```bash
make build       # bpf2go compile + Go binary -> bin/syn4ps3
make train       # train & quantize 4-class telemetry MLP -> testdata/weights_trained.json
make test        # unprivileged Go unit tests (-race)
make test-bpf    # privileged kernel BPF_PROG_TEST_RUN suite (checksums, wraparound, atomic swap)
make test-e2e    # sudo ./scripts/test_netns.sh (native driver-mode single-node E2E)
make test-chain  # sudo ./scripts/test_chain.sh (3-netns two-node chained XDP inference E2E)
make bench-e2e   # sudo ./scripts/bench_netns.sh (XDP driver vs XDP generic vs userspace Go UDP)
make test-all    # run the full suite
```
