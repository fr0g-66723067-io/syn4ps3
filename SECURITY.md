# Security policy

syn4ps3 executes fixed-point neural inference and authenticated control frames
directly inside Linux XDP hooks (`XDP_DROP` / `XDP_TX` / `bpf_redirect`), runs
host/container behavioral detection and optional synchronous BPF LSM enforcement
(`sys-serve`), verifies Ed25519 signed `"SYNS"` v2 models with anti-rollback
epochs, reconciles Kubernetes pod policy annotations, streams alerts over
optional mTLS sinks, runs a sandboxed swarm node actuator (`os.Root`), and
bridges LLM clients over MCP JSON-RPC 2.0. Defects in packet parsing, MAC or
Ed25519 signature verification, replay/rollback protection, BPF LSM exemption
or allowlist logic, Kubernetes annotation parsing, TLS/mTLS validation, sandbox
confinement, or MCP policy enforcement are security defects.

## Supported versions

The latest minor release on `main` (currently `v0.9.x`, moving to `v1.x`).
Fixes land on `main` and ship in the next signed tag; pre-releases
(`v1.0.0-rc.1`) exist for testing and are not supported. Older releases are not
backported.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: **Security -> Report a
vulnerability** in this repository
(<https://github.com/fr0g-66723067-io/syn4ps3/security/advisories/new>). The
report stays private until an advisory is published, and keeps discussion,
reproducer, and fix in one place.

If that channel is unavailable, email <fr0g@66723067.io> with `syn4ps3 security`
in the subject. No project PGP key is published; encrypt only with a key you
have verified out of band.

A useful report states:

- the version tested (`syn4ps3 version`), OS/arch, and Linux kernel version (`uname -r`);
- the exact command, flags, XDP attach mode (`driver`, `generic`, `offload`), or
  `sys-serve` enforcement mode (`audit`, `lsm`, `signal-stop`, `signal-kill`);
- minimal reproducer packets, frames, signed envelopes, pod annotations,
  JSON-RPC lines, or Go test code;
- what you expected versus what syn4ps3 did;
- whether you intend to publish, and on what timeline.

Do not attach production SipHash keys, Ed25519 private keys, TLS keys, or
third-party data you are not authorized to share.

We aim to acknowledge reports within seven days and agree on a disclosure date
with the reporter. This is a best-effort project with no bug bounty or SLA
beyond that acknowledgement.

## In scope

- **XDP / wire authentication bypass or forgery.** Forging, replaying, or
  cross-domain substituting any SipHash-2-4 authenticated frame (`"SYN5"` control
  opcodes, `"SYN5"` Hop-2 forwarded frames, `"SWR1"` replies, or `"SYNK"` peer
  messages), or abusing XDP reflection/amplification.
- **Signed model (`"SYNS"` v1/v2) verification or anti-rollback bypass.**
  Loading an unsigned, tampered, or epoch-rolled-back model when
  `--sys-model-pubkey` or `--min-epoch` / `--sys-min-epoch` is configured.
- **BPF verifier / memory safety defects.** Out-of-bounds reads/writes, signed
  integer overflow UB in `bpf/nn_core.h`, `bpf/v2_core.h`, or `bpf/sys_core.h`,
  uninitialized packet tail leakage, or verifier rejection regressions.
- **Host/LSM safety & allowlist bypasses.** Bypassing `(dev, ino)` binary
  allowlists via `comm` spoofing, breaking PID 1 / kthread / self exemptions,
  or privilege escalation through `sys-serve` / Helm RBAC / Kubernetes pod
  annotation parsing.
- **Alert sink TLS/mTLS & spool boundaries.** Certificate verification bypass
  when `--alert-sink-insecure-skip-verify` is false, unbounded disk spool
  growth beyond `--alert-spool-max-bytes`, or credential leakage in logs.
- **Sandbox escape.** Any `swarm-node` filesystem or blob operation reading,
  writing, listing, or stat'ing outside `--root` (including via symlinks,
  relative traversal, or non-regular files).
- **MCP policy bypass.** Executing mutating operations when `mcp-serve` runs in
  its default read-only mode (without `--allow-mutations` or explicit `--tools`),
  or bypassing `--require-init` / line-size limits.
- **Resource exhaustion.** Crafted packets, ringbuf bursts, or JSON-RPC input
  causing unbounded memory allocation, goroutine leaks, or lock starvation
  beyond documented caps.
- **Release integrity.** A published binary, container image, or OCI Helm chart
  that does not match `SHA256SUMS` / SLSA provenance, or a release workflow
  publishing from a branch instead of a signed tag.

## Out of scope

- Deployments that intentionally pass `--insecure-dev-key`,
  `--alert-sink-insecure-skip-verify`, or expose unencrypted UDP inference
  ports (`:9999`, `:9998`) to untrusted public networks without network-level
  ACLs. (v1 `"SYN4"` and v2 unauthenticated `OP_INFER` / `OP_PING` / `OP_STATS`
  are trusted-LAN data-plane opcodes; authenticated control, swarm dispatch,
  and peer sync use SipHash-2-4.)
- Enabling `--allow-mutations` or `--allow-host-metrics` and observing the
  documented mutating actions or host telemetry they authorize.
- Heuristic ML model misclassification or adversarial input vectors against
  bundled demo/calibrated weights in `testdata/` (see `docs/USE_CASES.md`
  §Honest Boundaries: `sys-serve` enforcement is defense-in-depth alongside
  standard OS/container isolation).
- Vulnerabilities in the Linux kernel, LLVM/Clang, or third-party Go
  dependencies; report those upstream.

## Safe harbour

Testing against local network namespaces, `BPF_PROG_TEST_RUN`, QEMU/lab VMs, or
hardware you own or are authorized to test is welcome. Reports are credited by
name or handle unless you ask otherwise.
