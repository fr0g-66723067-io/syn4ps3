# syn4ps3 Helm Chart

Production Helm chart for the `syn4ps3` host & kernel-event neural guard (`sys-serve`
DaemonSet) with least-privilege capabilities, read-only pod metadata RBAC, metrics,
Prometheus Operator resources, alert sink spooling, autopilot, and signed `"SYNS"`
v2 model verification.

## Prerequisites

Create the model ConfigMap in the release namespace (key defaults to
`v2_sys_model.json`):

```bash
kubectl create namespace syn4ps3

kubectl -n syn4ps3 create configmap syn4ps3-sys-model \
  --from-file=v2_sys_model.json=testdata/v2_sys_model.json
```

## Install (audit-first)

```bash
helm install syn4ps3 deploy/helm/syn4ps3 \
  --namespace syn4ps3 --create-namespace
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
  --set 'sys.nodeSelector.syn4ps3\.io/lsm=enforced'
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
  --set sys.autopilot.maxDenySpike=5`.
- Alert sink (Elastic bulk): `--set sys.alertSink.url=https://es:9200
  --set sys.alertSink.format=elastic-bulk
  --set sys.alertSink.indexName=syn4ps3-sys-alerts` (spools under
  `/var/lib/syn4ps3/spool` on the host). An optional bearer token secret can be
  wired with `sys.alertSink.tokenSecretName`/`tokenSecretKey`.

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
