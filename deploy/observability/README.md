# syn4ps3 Prometheus & Grafana Observability Pack

Ready-to-import monitoring assets matching the zero-dependency Prometheus `/metrics` exporter (`--metrics-listen` on `v2-serve`, `v2-serve-udp`, and `swarm-node`):

- [syn4ps3-alerts.yml](syn4ps3-alerts.yml): Prometheus alerting rules covering endpoint health, SipHash-2-4 `auth_fail` spikes, ringbuf drops, inline `XDP_DROP` surges, datapath errors, and autonomous plugin threshold adaptations.
- [syn4ps3-grafana-dashboard.json](syn4ps3-grafana-dashboard.json): Grafana dashboard (`uid: syn4ps3-xdp-v2`) with per-node templating and 5 panels covering SYN5 throughput, inline ML drops, control-plane security, XDP-to-XDP FIB forwarding, and dynamic eBPF plugin telemetry.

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
```
