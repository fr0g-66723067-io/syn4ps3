# syn4ps3 Helm Chart

Production Helm chart for the `syn4ps3` host & kernel-event neural guard (`sys-serve`
DaemonSet) with least-privilege capabilities, read-only pod metadata RBAC, metrics,
Prometheus Operator resources, alert sink spooling, autopilot, and signed `"SYNS"`
v2 model verification.

## Install (zero-touch, audit-first)

The chart bundles the calibrated Slot 0 (`v2_sys_model.json`), Slot 1 (`v2_sys_model_jit.json`), and Slot 2 (`v2_sys_model_strict.json`) models and creates the model ConfigMap automatically, so zero-touch `helm install` and GitOps `syn4ps3.66723067.io/model-slot` routing work out of the box:

```bash
helm install syn4ps3 deploy/helm/syn4ps3 \
  --namespace syn4ps3 --create-namespace
```

Or install the published OCI chart from GHCR:

```bash
helm install syn4ps3 oci://ghcr.io/fr0g-66723067-io/charts/syn4ps3 \
  --version 0.9.1 --namespace syn4ps3 --create-namespace
```

To use a custom or signed `"SYNS"` model ConfigMap you manage yourself, set
`sys.model.existingConfigMap=<name>` (disables the bundled ConfigMap) and
optionally `sys.model.key=<key>`. The deprecated `sys.modelConfigMap` value
remains supported as a fallback.

Run the post-install smoke test (checks `/healthz` and
`syn4ps3_sys_events_total` on `/metrics`):

```bash
helm test syn4ps3 --namespace syn4ps3
```

Defaults ship in **audit** mode (`sys.enforce=audit`), `alertFormat=ecs`,
`lineage=true`, `k8sAuto=true`, `fastFilter=true`. The DaemonSet probes
`:9110/healthz` and serves `/metrics`, with the GKE-proven security context
(`appArmorProfile: Unconfined`, `seccompProfile: Unconfined`,
`privileged: false`, `allowPrivilegeEscalation: false`,
`readOnlyRootFilesystem: true`, `runAsUser: 0`, dropped `ALL` and added
`BPF`, `PERFMON`, `SYS_ADMIN`, `DAC_OVERRIDE`, `SYS_RESOURCE`).

Validate rollout and telemetry:

```bash
kubectl -n syn4ps3 rollout status ds/syn4ps3-sys
kubectl -n syn4ps3 port-forward ds/syn4ps3-sys 9110:9110 &
curl -s http://127.0.0.1:9110/metrics | grep '^syn4ps3_sys_'
```

## Upgrade to enforcement

Scope enforcement to container workloads on selected node pools only (for example
a dedicated DaemonSet node pool) and switch to `--enforce lsm` after audit
validation:

```bash
helm upgrade syn4ps3 deploy/helm/syn4ps3 --namespace syn4ps3 \
  --set sys.enforce=lsm \
  --set sys.scopeCgroup=/sys/fs/cgroup/kubepods.slice \
  --set 'sys.nodeSelector.syn4ps3\.66723067\.io/lsm=enforced'
```

Notes:

- Setting `sys.scopeCgroup` mounts `/sys/fs/cgroup` read-write so the sys guard can
  resolve cgroup inodes; leave it empty for read-only.
- Tracepoint-only mode: `--set sys.noLsm=true --set sys.enforce=audit` (removes
  `SYS_ADMIN` and the `securityfs` mount; conflicts with `enforce=lsm`).
- Accepting a signed model: `sys.signedModel.enabled=true`,
  `sys.signedModel.pubkeySecretName=<secret>` (secret key `sys-model.pub`),
  and `sys.signedModel.minEpoch=<N>` (fail-closed Ed25519 `"SYNS"` v2 envelope).
- Autopilot: `--set sys.autopilot.enabled=true --set sys.autopilot.soak=24h
  --set sys.autopilot.maxDenySpike=5` (per-cgroup deny isolation; persists
  state to `sys.autopilot.stateFile`, default `/var/lib/syn4ps3/autopilot/state.json`,
  so soak timers and promoted cgroups survive DaemonSet restarts; skips pods
  carrying explicit GitOps `syn4ps3.66723067.io/*` annotations).
- Multi-model slots: `sys.model.bundleExtraSlots=true` (default) mounts Slot 1
  (`v2_sys_model_jit.json`) and Slot 2 (`v2_sys_model_strict.json`); supply
  custom slots from your own ConfigMap via `sys.model.extraSlots`
  (`[{id: 1, key: slot1.syns}, ...]`).
- Alert sink (Elastic bulk): `--set sys.alertSink.url=https://es:9200
  --set sys.alertSink.format=elastic-bulk
  --set sys.alertSink.indexName=syn4ps3-sys-alerts` (spools under
  `/var/lib/syn4ps3/spool` on the host). An optional bearer token secret can be
  wired with `sys.alertSink.tokenSecretName`/`tokenSecretKey`.
- Alert sink mTLS: set `sys.alertSink.tlsSecretName=<secret>` to mount the
  Secret read-only at `/etc/syn4ps3-sink-tls` and pass `--alert-sink-ca`,
  `--alert-sink-cert`, and `--alert-sink-key` from `caKey` (`ca.crt`),
  `certKey` (`tls.crt`), and `keyKey` (`tls.key`).

## GitOps pod annotations

With `sys.k8sAuto=true` (enabled by default), annotate any **workload Pod or Deployment template** to route its cgroup to a specific model slot or enforcement policy in `sys_cg_policy_map` automatically:

```yaml
metadata:
  annotations:
    syn4ps3.66723067.io/model-slot: "2"       # 0..3 (default: 0)
    syn4ps3.66723067.io/enforce: "lsm"        # audit | lsm | signal-stop | signal-kill
    syn4ps3.66723067.io/conf-threshold: "220" # 0..255
    syn4ps3.66723067.io/policy-mask: "0xfe"   # bitmask of classes 1..7
```

(`sys.podAnnotations` in `values.yaml` adds annotations to the `syn4ps3-sys` DaemonSet pods themselves.)

## Monitoring (`kube-prometheus-stack`)

Enable the ServiceMonitor and PrometheusRule (both default off):

```bash
helm upgrade syn4ps3 deploy/helm/syn4ps3 --namespace syn4ps3 \
  --set monitoring.serviceMonitor.enabled=true \
  --set monitoring.prometheusRule.enabled=true
```

- `ServiceMonitor` scrapes the headless `syn4ps3-sys-metrics` Service on `:9110`
  (`interval: 30s` by default).
- `PrometheusRule` mirrors all 7 `syn4ps3_sys` alerts from
  `deploy/observability/syn4ps3-alerts.yml`:
  `Syn4ps3SysLSMDenies`, `Syn4ps3SysCredDriftDetected`,
  `Syn4ps3SysMemoryAnomalyBurst`, `Syn4ps3SysRingbufDrops`,
  `Syn4ps3SysLSMDetached`, `Syn4ps3SysCanaryRollback`,
  `Syn4ps3SysXDPPeerTaintBurst`.
- Add release labels via `monitoring.serviceMonitor.labels` /
  `monitoring.prometheusRule.labels` if your Prometheus selects by label (e.g.
  `release: kube-prometheus-stack`).

## Uninstall

```bash
helm uninstall syn4ps3 --namespace syn4ps3
```
