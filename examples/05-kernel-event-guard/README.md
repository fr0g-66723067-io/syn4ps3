# Example 05: Kernel/Host-Event Guard -> Quantized 8-Class Model -> Live LSM Enforcement

Demonstrates the complete host-process security ML loop from live kernel event
mutation to bit-exact quantized inference and cgroup-scoped LSM enforcement:

1. **Record (`syn4ps3 sys-record`)**: attaches tracepoint/LSM hooks (`exec`,
   `commit_creds`, `mprotect`, `memfd`, `ptrace`, `bpf`/`kmod`, sockets, ...)
   and records per-process behavioral state into a labeled CSV dataset.
2. **Train & Quantize (`syn4ps3 sys-train` or PyTorch QAT)**: fits the
   `64 -> 32 -> 16 -> 8` residual GELU MLP on the exact 64-D `int8` feature
   vectors produced by `bpf/sys_core.h sys_proc_to_features()`
   (`syn4ps3.SysStateToFeatures` in Go). The classes are:
   `benign_sys`, `priv_escalation`, `mem_corruption`, `code_injection`,
   `fileless_exec`, `container_escape`, `kernel_tamper`, `cred_exfil_shell`.
3. **Serve (`syn4ps3 sys-serve --enforce audit`)**: runs the model in-kernel
   against live process state, initially audit-only with Prometheus `/metrics`.
4. **Enforce (`syn4ps3 sys-serve --enforce lsm --scope-cgroup ...`)**:
   tightens policy masks/thresholds (`sys-policy`) and enables LSM denial for
   a scoped cgroup after validating audit-mode classifications with `sys-watch`.

## Quick Run (Any OS, Unprivileged)

The Go demonstration is pure stdlib + `pkg/syn4ps3` and runs unprivileged on
Linux, macOS, and Windows:

```bash
./examples/05-kernel-event-guard/run.sh
```

It trains (or loads via `--weights`) the 8-class sys model with
`syn4ps3.TrainV2SysModel(2026, 160)`, extracts the exact 64-D feature vector for
realistic host scenarios (benign shell/compiler/JIT runtime, privilege
escalation with `CRED_DRIFT`, memory corruption with `SIGSEGV`/RWX/respawn,
fileless `memfd` exec, `ptrace` injection, container escape, kernel tamper,
credential exfil reverse shell), runs bit-exact int8 inference via
`V2Model.Forward(in, DefaultV2LUTs())`, prints predicted class + Softmax
confidence (`conf/255`), and exits non-zero if any benign profile alerts or any
canonical anomaly profile is classified benign.

Useful flags:

```bash
go run ./examples/05-kernel-event-guard \
  --weights sys_model.json \
  --out-csv sys_features.csv \
  --save-weights trained_model.json
```

## Deploy to Real Linux

```bash
make build

# 1. Audit-only recording + training
sudo ./bin/syn4ps3 sys-record --out sys_events.csv --duration 30s
./bin/syn4ps3 sys-train --dataset sys_events.csv --epochs 160 --out-weights sys_model.json

# 2. Serve audit-only and observe
sudo ./bin/syn4ps3 sys-serve --weights sys_model.json --enforce audit \
  --metrics-listen 127.0.0.1:9110
sudo ./bin/syn4ps3 sys-watch --count 20

# 3. Tune live and enable cgroup-scoped LSM enforcement
sudo ./bin/syn4ps3 sys-policy --policy-mask 0xFE --conf-threshold 220
sudo ./bin/syn4ps3 sys-serve --weights sys_model.json --enforce lsm \
  --scope-cgroup /sys/fs/cgroup/user.slice --policy-mask 0xFE --conf-threshold 220
```

The shipped systemd unit ships audit-only by default; add `--scope-cgroup`
and `--enforce lsm` only after validating recent alerts.
