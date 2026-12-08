# syn4ps3

CPU-only Linux eBPF CO-RE XDP + Go prototype that exchanges packed 29-byte binary frames over IPv4 UDP (`:9999`), runs a quantized fixed-point 2-layer MLP (`16 -> 8 -> 4`, zero floating-point ops) directly inside XDP hooks, streams asynchronous inference/drop telemetry over `BPF_MAP_TYPE_RINGBUF`, supports SmartNIC hardware offload (`XDP_FLAGS_HW_MODE`), and includes a static + UBSan/ASan + kernel verifier proof pipeline.

## Architecture

- **CO-RE Kernel space ([bpf/xdp_nn.c](bpf/xdp_nn.c), [bpf/nn_core.h](bpf/nn_core.h), [bpf/bpf_compat.h](bpf/bpf_compat.h))**:
  - **CO-RE BTF portability**: compiled directly against kernel-generated `bpf/vmlinux.h` (`bpftool btf dump file /sys/kernel/btf/vmlinux format c`) using `BPF_CORE_READ` / `preserve_access_index` relocations embedded in `.BTF` + `.BTF.ext`.
  - **Wire protocol**: 29-byte packed frame (`magic="SYN4"`, `seq`, `ack`, `flags`, `int8[16]` payload); strict verifier bounds checks; non-matching traffic passes via `XDP_PASS`.
  - **Atomic double-buffered weight hot-swap**: full 216-byte model (`W1`, `B1`, `W2`, `B2`, `shift1`, `shift2`) stored in a 2-slot `BPF_MAP_TYPE_ARRAY` (`model_map`) indexed by `active_map[0]`.
  - **Asynchronous ring buffer telemetry (`events_rb`)**: lock-free `BPF_MAP_TYPE_RINGBUF` (256 KiB) exporting 32-byte `syn_event` records (`ts_ns`, `src_ip`, `src_port`, `seq`, `ingress_ifindex`, `action`, `active_slot`, `out[4]`, `pred_class`) without blocking XDP (`--telemetry=true|false`).
  - **Hardened hybrid deduplication**: `dedup_map` (`BPF_MAP_TYPE_HASH`, keyed by `(src_ip, src_port)`) with RFC 1982 signed 32-bit sequence wraparound.
  - **Chained two-node XDP inference**: `xdp_stage1_in_prog` runs Layer 1 (`16 -> 8` + ReLU) on Node A and `bpf_redirect`s to Node B; `xdp_stage2_prog` runs Layer 2 (`8 -> 4`) and returns via `XDP_TX`; `xdp_stage1_out_prog` redirects the reply straight back to the client.
  - **SmartNIC hardware offload (`xdp_nn_offload_prog`)**: dedicated hardware-offloadable XDP MLP using only `BPF_MAP_TYPE_ARRAY` (`offload_model_map`, `map_ifindex`) + `prog_ifindex` + `XDP_FLAGS_HW_MODE`, verified on Linux `netdevsim`.
- **Userspace control plane & tooling ([cmd/syn4ps3/main.go](cmd/syn4ps3/main.go))**:
  - `serve` (`generic`, `driver`, `offload`, `auto`), `serve-stage1`, `serve-stage2`, `serve-udp`, `stub`
  - `watch`: asynchronous `BPF_MAP_TYPE_RINGBUF` telemetry subscriber (`--json` / human-readable)
  - `swap` / `stats` / `send` / `bench` / `train`
  - `probe`: enumerates NICs and probes `XDP_FLAGS_HW_MODE` offload capability
  - `verify`: audits `.BTF`/`.BTF.ext` CO-RE sections, zero float ops, and kernel verifier proof stats across all 6 XDP programs
- **Static & Sanitizer Verification ([verify/verify_core.c](verify/verify_core.c))**:
  - Runs Clang Static Analyzer + host UBSan/ASan (`signed-integer-overflow,shift,bounds`) across 100,000 randomized MLP trials and 20,000 odd-byte IPv4/UDP checksum trials on the exact shared `bpf/nn_core.h` implementation.

## Build, Verify, Test & Benchmark

```bash
make build         # generate bpf/vmlinux.h + bpf2go CO-RE object + bin/syn4ps3
make train         # train & quantize 4-class telemetry MLP -> testdata/weights_trained.json
make verify        # Clang Static Analyzer + UBSan/ASan (120k trials) + kernel verifier audit
make test          # unprivileged Go unit tests (-race)
make test-bpf      # privileged kernel BPF_PROG_TEST_RUN suite (checksums, wraparound, ringbuf, offload)
make test-e2e      # sudo ./scripts/test_netns.sh (driver-mode E2E + live ringbuf watch)
make test-chain    # sudo ./scripts/test_chain.sh (3-netns two-node chained XDP E2E)
make test-offload  # sudo ./scripts/test_offload.sh (NIC probe + netdevsim xdpoffload test)
make bench-e2e     # sudo ./scripts/bench_netns.sh (XDP driver/generic +/- ringbuf vs userspace UDP)
make test-all      # run everything end to end
```
