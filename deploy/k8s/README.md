# Kubernetes DaemonSet Deployment (`deploy/k8s`)

This pack deploys `syn4ps3 v2-serve` across Linux (`amd64` and `arm64`) Kubernetes nodes (`k3s`, EKS, GKE, kubeadm) using least-privilege capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_NET_RAW`) rather than `privileged: true`, a `scratch` static container image, Secret-mounted `0400` SipHash-2-4 keys, `/healthz` probes, and Prometheus `/metrics` scraping.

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

## 2. Create Namespace, Secret Key, and Model ConfigMap

```bash
kubectl apply -f deploy/k8s/namespace.yaml

# Generate a fresh 128-bit SipHash-2-4 key directly into a Kubernetes Secret (no plaintext file on disk)
syn4ps3 keygen --stdout | tr -d '\n' | \
  kubectl -n syn4ps3 create secret generic syn4ps3-auth-key --from-file=swarm.key=/dev/stdin

# Mount your quantized v2 model weights JSON
kubectl -n syn4ps3 create configmap syn4ps3-models \
  --from-file=v2_weights_0.json=testdata/v2_weights_0.json
```

## 3. Deploy the DaemonSet & Metrics Service

Update `SYN4PS3_IFACE` (default `eth0`) and `image:` in `deploy/k8s/daemonset.yaml` if needed, then apply:

```bash
kubectl apply -f deploy/k8s/daemonset.yaml
kubectl apply -f deploy/k8s/service-metrics.yaml
kubectl -n syn4ps3 rollout status ds/syn4ps3-v2
```

## 4. Zero-Downtime Key Rotation

1. Update the Secret with a new 128-bit key:
   ```bash
   syn4ps3 keygen --stdout | tr -d '\n' | \
     kubectl -n syn4ps3 create secret generic syn4ps3-auth-key \
       --from-file=swarm.key=/dev/stdin --dry-run=client -o yaml | kubectl apply -f -
   ```
2. Wait for kubelet to project the updated Secret (~60s), then signal `SIGHUP` to reload the key into `v2_ctrl_map` while keeping the previous key in the grace slot (zero packet drops while clients switch over). Once all clients use the new key, trigger a final `v2-rotate-key --clear-grace` or rolling restart to purge the previous grace key.

## 5. Observability

The DaemonSet exposes `/metrics` and `/healthz` on port `9108` with standard `prometheus.io/*` annotations and a headless `syn4ps3-v2-metrics` Service. Import `deploy/observability/syn4ps3-alerts.yml` and `deploy/observability/syn4ps3-grafana-dashboard.json` directly into Prometheus and Grafana.
