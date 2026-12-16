# Kubernetes DaemonSet Deployment (`deploy/k8s`)

This pack deploys `syn4ps3 v2-serve` across Linux (`amd64` and `arm64`) Kubernetes nodes (`k3s`, EKS, GKE, kubeadm) using least-privilege capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_NET_RAW`) rather than `privileged: true`, a `scratch` static container image, Secret-mounted `0400` SipHash-2-4 keys, `/healthz` probes, and Prometheus `/metrics` scraping. The multi-arch `scratch` `Dockerfile` exposes `9110/tcp` and was live-verified via `docker build` + `docker run --cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN` with **38/38 CO-RE programs `verified=true`** and no `privileged: true`.

It also ships [`daemonset-sys.yaml`](daemonset-sys.yaml), a dedicated DaemonSet (`syn4ps3-sys`, image `v0.7.0`) for the host & kernel-event guard (`sys-serve`), running alongside the XDP dataplane with the two-stage fast pre-filter (`--fast-filter=true`), optional Ed25519 `"SYNS"` v2 model verification and epoch anti-rollback (`--sys-model-pubkey`, `--min-epoch`), per-cgroup multi-model policy routing (`sys_cg_policy_map`), structured OCSF/ECS alerts with `/proc` lineage, and Kubernetes/container cgroup workload enrichment (`--k8s-pod-meta`, `--cgroup-root`).

**Phase 6 (`v0.9.0`) deployment additions**: GitOps pod-annotation policy routing through `--k8s-auto` — annotate pods with `syn4ps3.66723067.io/model-slot` (`0..3`), `syn4ps3.66723067.io/enforce` (`audit|lsm|signal-stop|signal-kill`), `syn4ps3.66723067.io/conf-threshold` (`0..255`), and `syn4ps3.66723067.io/policy-mask`; the pod informer automatically reconciles pinned `sys_cg_policy_map` entries as pods start, update, and terminate. mTLS/custom-CA durable alert sink flags (`--alert-sink-ca`, `--alert-sink-cert`, `--alert-sink-key`, `--alert-sink-insecure-skip-verify`) and the Helm `sys.alertSink.tlsSecretName` Secret mount harden ECS/OCSF alert delivery. Runtime accuracy fixes include boot-anchored UTC wall-clock ECS `@timestamp` / OCSF `time`, `container.image.name` in both formats, container-mount-namespace-safe `ResolvePIDExeInode` (`os.Stat("/proc/<pid>/exe")`) in autopilot inode allowlisting, centralized `SysCGPolicyFlagActive`, and `sock_connect_count` in the fast pre-filter risk signature. The slot 0 model `testdata/v2_sys_model.json` is IAT-invariant (17 zeroed IAT columns `f10, f48..f63`, `shifts=8,6,6`): `0/600` high-conf baseline benign FP, `0/246` full / `0/72` 30%-held-out real benign FP, `99.58%–100%` real corpus recall, `10/10` example-05 at `98.8%–99.6%` confidence; cgroup-scoped `make eval-sys-blind` measured on Linux 7.0 gives `0.00%` (`0/500`) blind benign FP, `11` live autopilot promotions, `5/5` unseen OOD attacks caught, and `667/667` (`bad=0`) wall-clock ECS `@timestamp` lines delivered over HTTP (`BLIND_EVAL_OK`).

**Phase 5 (`v0.8.0`) deployment additions**: the live Kubernetes pod watcher (`--k8s-auto`, zero-dependency stdlib HTTPS/TLS informer populating `WorkloadMeta.Image` + pod metadata), staged audit→LSM autopilot (`--autopilot`, `--autopilot-soak`, `--autopilot-max-deny` with inode auto-allowlist and automatic revert on `lsm_deny` spikes), the durable non-blocking alert sink (`--alert-sink-url`, `--alert-sink-format webhook|elastic-bulk|otlp`, `--alert-sink-index`, `--alert-sink-auth-env`, `--alert-spool-dir`, `--alert-spool-max-bytes`), calibrated 4-slot models (`testdata/v2_sys_model.json` slot 0 default, `v2_sys_model_jit.json` slot 1, `v2_sys_model_strict.json` slot 2), and the measured Linux 7.0 blind benchmark (`make eval-sys-blind`: `15,338` benign evals, `0.54%` FP, `14` autopilot promotions, `4/4` unseen OOD attacks caught, `94/94` alerts delivered to the ECS sink).

A Helm v3 chart (**`v0.9.0`**) lives in [`../helm/syn4ps3/`](../helm/syn4ps3/README.md) with RBAC, the GKE-proven AppArmor/seccomp/capabilities DaemonSet, a byte-synced default model ConfigMap (`sys.model.createConfigMap: true` from `files/v2_sys_model.json`, overridable via `sys.model.existingConfigMap`), mTLS alert-sink Secret mount (`sys.alertSink.tlsSecretName`), a `helm test` hook Pod (`templates/tests/test-metrics.yaml`), `ServiceMonitor`, and `PrometheusRule`. CI (`.github/workflows/ci.yml`) gates Helm `lint`/`template` plus rendered-flag ↔ `sys-serve` CLI-flag parity, and `.github/workflows/container.yml` publishes the chart to `oci://ghcr.io/fr0g-66723067-io/charts/syn4ps3`. Integration packs: [`../integrations/elastic/`](../integrations/elastic/README.md) (Elastic 9.x ECS template + 3 Elastic Security detection rules NDJSON) and [`../integrations/mcp/`](../integrations/mcp/README.md) (20-tool MCP stdio config + defensive containment runbook).

**Live GKE verification** (`v1.36.6-gke.1146000`, `Ubuntu 24.04.5 LTS`, kernel `6.8.0-1066-gke`, `containerd://2.3.7`, `privileged: false`): on Ubuntu containerd nodes, `appArmorProfile: { type: Unconfined }`, `seccompProfile: { type: Unconfined }`, `DAC_OVERRIDE`, `SYS_RESOURCE`, and the `/sys/kernel/tracing` hostPath mount are required for `/sys/fs/bpf` pinning and tracepoint attachment (codified in `daemonset-sys.yaml`). The live pod returned `/healthz` `HTTP 200` and `/metrics` scraped `1,563` live cluster events, `917` MLP evals, `455` fast-filter skips, `0` ringbuf drops, and `0` errors.

## 1. Pull or Build the Multi-Arch Container Image

Tagged releases (`vX.Y.Z`) automatically publish signed SLSA-attested multi-arch (`linux/amd64`, `linux/arm64`) `scratch` images via `.github/workflows/container.yml`:

```bash
docker pull ghcr.io/fr0g-66723067-io/syn4ps3:v0.7.0
```

Or build locally:

```bash
# Single-arch local build
docker build --build-arg VERSION=v0.7.0 --build-arg COMMIT=$(git rev-parse --short=12 HEAD) \
  -t syn4ps3:local .

# Multi-arch buildx push to your registry (linux/amd64 + linux/arm64)
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=v0.7.0 --build-arg COMMIT=$(git rev-parse --short=12 HEAD) \
  -t <registry>/syn4ps3:v0.7.0 --push .
```

## 2. Create Namespace, Secret Key, and Model ConfigMaps

```bash
kubectl apply -f deploy/k8s/namespace.yaml

# Generate a fresh 128-bit SipHash-2-4 key directly into a Kubernetes Secret (no plaintext file on disk)
syn4ps3 keygen --stdout | tr -d '\n' | \
  kubectl -n syn4ps3 create secret generic syn4ps3-auth-key --from-file=swarm.key=/dev/stdin

# Mount your quantized v2 model weights JSON
kubectl -n syn4ps3 create configmap syn4ps3-models \
  --from-file=v2_weights_0.json=testdata/v2_weights_0.json

# Sys guard model config (mounted at /etc/syn4ps3/v2_sys_model.json)
kubectl -n syn4ps3 create configmap syn4ps3-sys-model \
  --from-file=v2_sys_model.json=testdata/v2_sys_model.json
```

## 3. Deploy the DaemonSets & Metrics Services

Update `SYN4PS3_IFACE` (default `eth0`) and `image:` in `deploy/k8s/daemonset.yaml` if needed, then apply:

```bash
kubectl apply -f deploy/k8s/daemonset.yaml
kubectl apply -f deploy/k8s/service-metrics.yaml
kubectl -n syn4ps3 rollout status ds/syn4ps3-v2
```

Deploy the host & kernel-event guard (`sys`):

```bash
kubectl apply -f deploy/k8s/daemonset-sys.yaml
kubectl -n syn4ps3 rollout status ds/syn4ps3-sys
```

`daemonset-sys.yaml` includes its own headless metrics Service `syn4ps3-sys-metrics` (port `9110`, `/metrics`, `/healthz`) and ships in **audit-first** mode:

```yaml
args:
  - sys-serve
  - --weights
  - /etc/syn4ps3/v2_sys_model.json
  - --enforce
  - audit
  - --pin-dir
  - /sys/fs/bpf/syn4ps3_sys
  - --metrics-listen
  - 0.0.0.0:9110
  - --fast-filter=true
```

### Audit-first rollout and scoped enforcement

1. Deploy with `--enforce audit` and validate telemetry, dashboards (`syn4ps3-grafana-dashboard.json`), and alert noise.
2. To enforce only on container workloads on the node, add `--scope-cgroup /sys/fs/cgroup/kubepods.slice` to the args and mount `/sys/fs/cgroup` read-write (for the scoped-cgroup configuration; the shipped audit manifest mounts it read-only). Keep `--enforce audit` until scoping is confirmed, then switch to `--enforce lsm`.
3. The manifest requires `SYS_ADMIN` only because Linux requires it to attach BPF LSM trampolines (`/sys/kernel/security` mounted read-only). For a **tracepoint-only** deployment, add `--no-lsm` to args, remove `SYS_ADMIN` from `capabilities.add`, and drop the `securityfs` mount; `syn4ps3_sys_lsm_attached` will then report `0` (the `Syn4ps3SysLSMDetached` alert should be muted or excluded for nodes intentionally running `--no-lsm`). Note that `--no-lsm` conflicts with `--enforce lsm`, so tracepoint-only deployments must stay in `audit`, `signal-stop`, or `signal-kill` enforcement mode.
4. **Workload enrichment, lineage & SIEM alerts**: mount a pod metadata JSON (nodes/pods map for the node) and pass `--k8s-pod-meta /etc/syn4ps3/pod-meta.json`; `internal/sysmeta` resolves each `cgroup_id` to `{runtime, namespace, pod_uid, pod_name, container_id, unit}` across systemd/cgroupfs kubepods, Docker, Podman, and systemd units, adding `"workload"` metadata to alerts. Pass `--alert-format ocsf` (OCSF v1.1.0 Detection Findings, `class_uid: 2004`) or `--alert-format ecs` (Elastic ECS 8.11) and `--lineage` to include process-tree ancestry from `/proc/<pid>/{stat,exe,cmdline}` (up to 6 ancestors).
   - **Per-cgroup multi-model policy routing**: load additional host-event model slots with repeatable `--model-slot 1=/etc/syn4ps3/sys-model-alt.json` (slots `1..3`, `SYS_MAX_MODELS=4`), then route individual cgroups/pods via `syn4ps3 sys-cg-policy --cgroup <path-or-id> --model-id <0..3> --enforce <mode> --policy-mask <hex> --conf-threshold <0..255>` (or MCP `sys_cg_policy`). Entries live in `sys_cg_policy_map` (`BPF_MAP_TYPE_HASH`, 1024 entries, 8-byte policy record) and override global policy per cgroup.
5. **Signed sys models, anti-rollback epoch and canary rollout**: generate an Ed25519 keypair with `syn4ps3 sys-keygen`, sign the model with `syn4ps3 sys-sign --epoch <N>` into an 80-byte `"SYNS"` v2 envelope (`magic + version=2 + reserved + uint64 LE epoch + 64-byte Ed25519 sig` over `header[0:16] || rawModel`), and mount the public key with `--sys-model-pubkey=/etc/syn4ps3/sys-model.pub` plus `--min-epoch <N>` (both fail-closed). In the `syn4ps3-sys` ConfigMap/Secret use the signed `"SYNS"` file as `--weights`; `swarm-node` peers additionally support `--sys-model-privkey`, `--sys-min-epoch`, `--sys-sign-epoch`, `--canary-window`, and `--canary-max-deny-spike` to reject older validly-signed replays (`SysReplayRejects()`) and automatically roll back if `syn4ps3_sys_lsm_deny_total` spikes after a hot-swap.

## 4. Zero-Downtime Key Rotation

1. Update the Secret with a new 128-bit key:
   ```bash
   syn4ps3 keygen --stdout | tr -d '\n' | \
     kubectl -n syn4ps3 create secret generic syn4ps3-auth-key \
       --from-file=swarm.key=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -
   ```
2. Wait for kubelet to project the updated Secret (~60s), then signal `SIGHUP` to reload the key into `v2_ctrl_map` while keeping the previous key in the grace slot (zero packet drops while clients switch over). Once all clients use the new key, trigger a final `v2-rotate-key --clear-grace` or rolling restart to purge the previous grace key.

## 5. Observability

The XDP DaemonSet exposes `/metrics` and `/healthz` on port `9108` (headless Service `syn4ps3-v2-metrics`); the sys DaemonSet exposes the same paths on port `9110` (headless Service `syn4ps3-sys-metrics`). Both carry standard `prometheus.io/*` annotations. Import `deploy/observability/syn4ps3-alerts.yml` and `deploy/observability/syn4ps3-grafana-dashboard.json` directly into Prometheus and Grafana, and add `9110` as a scrape target (see `deploy/observability/README.md`).
