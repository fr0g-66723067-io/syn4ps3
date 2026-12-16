# syn4ps3 Prometheus & Grafana Observability Pack

Ready-to-import monitoring assets matching the zero-dependency Prometheus `/metrics` exporter (`--metrics-listen` on `v2-serve`, `v2-serve-udp`, `swarm-node`, and `sys-serve`):

- [syn4ps3-alerts.yml](syn4ps3-alerts.yml): Prometheus alerting rules covering two groups:
  - `syn4ps3-xdp-dataplane`: endpoint health, SipHash-2-4 `auth_fail` spikes, ringbuf drops, inline `XDP_DROP` surges, datapath errors, and autonomous plugin threshold adaptations.
  - `syn4ps3_sys`: 7 host & kernel-event guard alerts — `Syn4ps3SysLSMDenies`, `Syn4ps3SysCredDriftDetected`, `Syn4ps3SysMemoryAnomalyBurst`, `Syn4ps3SysRingbufDrops`, `Syn4ps3SysLSMDetached`, `Syn4ps3SysCanaryRollback` (critical, `increase(syn4ps3_sys_canary_rollback_total[15m]) > 0`), and `Syn4ps3SysXDPPeerTaintBurst` (warning, `increase(syn4ps3_sys_xdp_peer_taint_total[5m]) > 20`).
- [syn4ps3-grafana-dashboard.json](syn4ps3-grafana-dashboard.json): Grafana dashboard (`uid: syn4ps3-xdp-v2`) with per-node templating, 5 XDP v2 panels covering SYN5 throughput, inline ML drops, control-plane security, XDP-to-XDP FIB forwarding, and dynamic eBPF plugin telemetry, plus a **Host & Kernel-Event Guard (sys)** row with panels for:
  - `rate(syn4ps3_sys_events_total[1m])` and `rate(syn4ps3_sys_evals_total[1m])`
  - `rate(syn4ps3_sys_alerts_total[1m])`, `rate(syn4ps3_sys_lsm_deny_total[1m])`, `rate(syn4ps3_sys_sig_stop_total[1m])`, `rate(syn4ps3_sys_sig_kill_total[1m])`
  - `rate(syn4ps3_sys_cred_drift_total[1m])` and `rate(syn4ps3_sys_mem_anom_total[1m])`
  - `syn4ps3_sys_lsm_attached` (stat), `rate(syn4ps3_sys_ring_drop_total[1m])`, `rate(syn4ps3_sys_reentrant_skip_total[1m])`, `rate(syn4ps3_sys_scope_bypass_total[1m])`
  - Fast-filter, quarantine, canary, and active model panels: `rate(syn4ps3_sys_fast_filter_skip_total[1m])`, `rate(syn4ps3_sys_xdp_peer_taint_total[1m])`, `increase(syn4ps3_sys_canary_rollback_total[15m])`, and `syn4ps3_sys_model_info{sha256="..."}` (plus `syn4ps3_sys_sink_*` and `syn4ps3_sys_autopilot_*` counters on `/metrics`)

## Prometheus Scrape Snippet

```yaml
rule_files:
  - /etc/prometheus/rules/syn4ps3-alerts.yml

scrape_configs:
  - job_name: syn4ps3
    scrape_interval: 10s
    static_configs:
      - targets:
          - 127.0.0.1:9108   # v2-serve / v2-serve-udp
          - 127.0.0.1:9109   # swarm-node
          - 127.0.0.1:9110   # sys-serve (host & kernel-event guard)
```
