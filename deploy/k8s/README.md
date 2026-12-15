# Kubernetes DaemonSet Deployment (`deploy/k8s`)

This pack deploys `syn4ps3 v2-serve` across Linux (`amd64` and `arm64`) Kubernetes nodes (`k3s`, EKS, GKE, kubeadm) using least-privilege capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_NET_RAW`) rather than `privileged: true`, a `scratch` static container image, Secret-mounted `0400` SipHash-2-4 keys, `/healthz` probes, and Prometheus `/metrics` scraping. The multi-arch `scratch` `Dockerfile` exposes `9110/tcp` and was live-verified via `docker build` + `docker run --cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN` with **37/37 CO-RE programs `verified=true`** and no `privileged: true`.

It also ships [`daemonset-sys.yaml`](daemonset-sys.yaml), a dedicated DaemonSet (`syn4ps3-sys`) for the host & kernel-event guard (`sys-serve`), running alongside the XDP dataplane with the two-stage fast pre-filter (`--fast-filter=true`), optional Ed25519 `"SYNS"` model verification (`--sys-model-pubkey`), and Kubernetes/container cgroup workload enrichment (`--k8s-pod-meta`, `--cgroup-root`).

## 1. Pull or Build the Multi-Arch Container Image

Tagged releases (`vX.Y.Z`) automatically publish signed SLSA-attested multi-arch (`linux/amd64`, `linux/arm64`) `scratch` images via `.github/workflows/container.yml`:

```bash
docker pull ghcr.io/fr0g-66723067-io/syn4ps3:v0.5.0
```

Or build locally:

```bash
# Single-arch local build
docker build --build-arg VERSION=v0.5.0 --build-arg COMMIT=$(git rev-parse --short=12 HEAD) \
  -t syn4ps3:local .

# Multi-arch buildx push to your registry (linux/amd64 + linux/arm64)
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=v0.5.0 --build-arg COMMIT=$(git rev-parse --short=12 HEAD) \
  -t <registry>/syn4ps3:v0.5.0 --push .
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
4. **Workload enrichment**: mount a pod metadata JSON (nodes/pods map for the node) and pass `--k8s-pod-meta /etc/syn4ps3/pod-meta.json`; `internal/sysmeta` resolves each `cgroup_id` to `{runtime, namespace, pod_uid, pod_name, container_id, unit}` across systemd/cgroupfs kubepods, Docker, Podman, and systemd units, adding `"workload"` metadata to JSONL alerts.
5. **Signed sys models and canary rollout**: generate an Ed25519 keypair with `syn4ps3 sys-keygen`, sign the model with `syn4ps3 sys-sign` into a 3,000-byte `"SYNS"` envelope (72-byte header + 2,928-byte model), and mount the public key with `--sys-model-pubkey=/etc/syn4ps3/sys-model.pub` (fail-closed). In the `syn4ps3-sys` ConfigMap/Secret use the signed `"SYNS"` file as `--weights`; `swarm-node` peers additionally support `--sys-model-privkey`, `--canary-window`, and `--canary-max-deny-spike` for automatic rollback if `syn4ps3_sys_lsm_deny_total` spikes after a hot-swap.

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
