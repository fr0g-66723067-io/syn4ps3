# syn4ps3 Elastic Security Integration Pack

Ships an Elastic Common Schema (ECS 8.11) index template and three Elastic
Security detection rules for `syn4ps3 sys` kernel/host anomaly alerts.

## 1. Emit ECS alerts to Elastic

Run `syn4ps3 sys-serve` with ECS formatting, lineage, and a durable spool that
bulk-ships to Elasticsearch:

```bash
syn4ps3 sys-serve \
  --weights /etc/syn4ps3/v2_sys_model.json \
  --enforce audit \
  --alert-format ecs \
  --lineage \
  --k8s-pod-meta /etc/syn4ps3/pod-meta.json \
  --alert-sink-url https://elasticsearch.example.internal:9200 \
  --alert-sink-format elastic-bulk \
  --alert-sink-index syn4ps3-sys-alerts \
  --alert-spool-dir /var/lib/syn4ps3/spool \
  --alert-spool-max-bytes 16777216
```

(On Kubernetes the Helm chart wires the same flags from `values.yaml`:
`sys.alertFormat=ecs`, `sys.alertSink.url`,
`sys.alertSink.format=elastic-bulk`, `sys.alertSink.indexName`,
`sys.alertSink.spoolDir`, `sys.alertSink.spoolMaxBytes`.)

Each emitted document carries `@timestamp`, `ecs.version: "8.11"`, `event.*`,
`process.*` (including `process.ancestry`), `user.*`, `host.name`,
`destination.*`, `container.*`, `kubernetes.*`, and `syn4ps3.*` (`class`,
`hook`, `confidence`, `model_id`, `active_slot`, `enforced`, `cgroup_id`,
`path_hint`).

## 2. Import the composable index template

```bash
curl -sS -X PUT "https://elasticsearch:9200/_index_template/syn4ps3-sys-alerts" \
  -u elastic:"$ELASTIC_PASSWORD" \
  -H 'Content-Type: application/json' \
  --data-binary @deploy/integrations/elastic/syn4ps3-sys-ecs-template.json
```

This matches `syn4ps3-sys-alerts-*` and maps ECS 8.11 fields plus
`syn4ps3.*`, `kubernetes.*`, `container.*`, and `process.ancestry`.

## 3. Import the Elastic Security detection rules

Import the three rules from
[`syn4ps3-sys-detection-rules.ndjson`](syn4ps3-sys-detection-rules.ndjson)
(one JSON rule object per line):

```bash
curl -sS -X POST "https://kibana:5601/api/detection_engine/rules/_import" \
  -u elastic:"$ELASTIC_PASSWORD" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: multipart/form-data' \
  -F 'file=@deploy/integrations/elastic/syn4ps3-sys-detection-rules.ndjson' \
  -F 'overwrite=true'
```

Rules:

1. **syn4ps3 High-Confidence Kernel Anomaly** — `syn4ps3.enforced: true or syn4ps3.confidence >= 220`
2. **syn4ps3 Service-to-Shell and Credential Exfiltration** — `syn4ps3.class: "cred_exfil_shell" or syn4ps3.class: "priv_escalation"`
3. **syn4ps3 Fileless Execution and Code Injection** — `syn4ps3.class: ("fileless_exec" or "code_injection" or "container_escape")`

All three query `syn4ps3-sys-alerts-*` with KQL and the `syn4ps3.*` field names
produced by `internal/sysmeta.FormatECSAlert`.
