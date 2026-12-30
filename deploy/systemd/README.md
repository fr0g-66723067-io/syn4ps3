# Hardened Linux `systemd` Deployment Templates

These units run `syn4ps3 v2-serve`, `syn4ps3 swarm-node`, or `syn4ps3 sys-serve` as a dedicated unprivileged system user with a minimal capability set (no full `root`), read-only `/etc/syn4ps3`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, and local-only Prometheus `/metrics`.

| Unit | Service | Capabilities | Metrics |
| --- | --- | --- | --- |
| `syn4ps3-v2.service` | `syn4ps3 v2-serve` (4-stage XDP ML engine) | `CAP_BPF CAP_NET_ADMIN CAP_PERFMON` | `127.0.0.1:9108` |
| `syn4ps3-v2-ai-attacker.service` | `syn4ps3 v2-serve` (inline AI-attacker XDP defense, audit-first) | `CAP_BPF CAP_NET_ADMIN CAP_PERFMON` | `127.0.0.1:9108` |
| `syn4ps3-swarm.service` | `syn4ps3 swarm-node` (sandboxed swarm worker) | `CAP_BPF CAP_NET_ADMIN CAP_PERFMON` | `127.0.0.1:9109` |
| `syn4ps3-sys.service` | `syn4ps3 sys-serve` (system-wide eBPF behavior monitor) | `CAP_BPF CAP_PERFMON CAP_SYS_ADMIN` | `127.0.0.1:9110` |

## Installation

```bash
# 1. Create dedicated service user and directories
sudo useradd --system --no-create-home --shell /usr/sbin/nologin syn4ps3
sudo install -d -o syn4ps3 -g syn4ps3 -m 0750 /etc/syn4ps3
sudo install -d -o syn4ps3 -g syn4ps3 -m 0700 /var/lib/syn4ps3/sandbox

# 2. Generate a 128-bit SipHash-2-4 secret key (mode 0600, owned by syn4ps3)
sudo /usr/local/bin/syn4ps3 keygen --out /etc/syn4ps3/swarm.key
sudo chown syn4ps3:syn4ps3 /etc/syn4ps3/swarm.key

# 3. Copy quantized model(s) and create environment file
sudo cp testdata/v2_weights_0.json /etc/syn4ps3/v2_weights_0.json
sudo cp testdata/v2_sys_model.json /etc/syn4ps3/v2_sys_model.json
sudo tee /etc/syn4ps3/v2.env >/dev/null <<'EOF'
SYN4PS3_IFACE=eth0
SYN4PS3_XDP_MODE=driver
SYN4PS3_POLICY_MASK=0x06
EOF

# 4. Install unit(s) and start
sudo cp deploy/systemd/syn4ps3-v2.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now syn4ps3-v2.service

# 5. Verify health and Prometheus metrics
curl -fsS http://127.0.0.1:9108/healthz
curl -fsS http://127.0.0.1:9108/metrics | head -n 20
```

> **Note on `/sys/fs/bpf`**: Ensure `bpffs` is mounted (`mount | grep /sys/fs/bpf`) and writable by `syn4ps3` (or pre-create `/sys/fs/bpf/syn4ps3_v2` owned by `syn4ps3:syn4ps3`).

## `syn4ps3 sys-serve` (system-wide eBPF monitor)

`syn4ps3-sys.service` attaches system-wide monotonic-counter tracepoints (process, socket, signal, and fault families) and scores each process against the 8-class sys behavioral model. It runs in `--scope-cgroup` / audit-first mode before any enforcement is enabled.

### Safe audit-first rollout

1. Pre-create the pin directory, install the unit, and start with `--enforce audit` (the shipped default — no `--scope-cgroup` flag is set in the unit):

   ```bash
   sudo install -d -o syn4ps3 -g syn4ps3 -m 0750 /sys/fs/bpf/syn4ps3_sys
   sudo cp deploy/systemd/syn4ps3-sys.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now syn4ps3-sys.service
   curl -fsS http://127.0.0.1:9110/healthz
   curl -fsS http://127.0.0.1:9110/metrics | head -n 20
   ```

2. In `audit` mode all verdicts are logged and exported via metrics but no process is blocked. Run for at least one representative workload cycle and confirm low false-positive volume before changing `--enforce`.

3. Transition to enforcement only after audit review. Add `--scope-cgroup <cgroup-path>` (e.g. a dedicated service or container slice) to `ExecStart` as the scoped-enforcement step, so only target workloads are scored/enforced while the rest of the host stays monitored read-only.

4. `systemctl reload syn4ps3-sys.service` sends `SIGHUP` so the model/policy can be reloaded without re-attaching BPF programs.

### `CAP_SYS_ADMIN` vs `--no-lsm`

The shipped unit requests `CAP_BPF CAP_PERFMON CAP_SYS_ADMIN`. On Linux, attaching a BPF LSM trampoline (`lsm/bpf`) requires `CAP_SYS_ADMIN` in addition to `CAP_BPF`; this is a kernel requirement, not a unit-choice.

If you run tracepoint-only (`--no-lsm`), the LSM hook is never attached and `CAP_SYS_ADMIN` is unnecessary. Drop it by editing both capability lines in the unit:

```ini
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
AmbientCapabilities=CAP_BPF CAP_PERFMON
```

and add `--no-lsm` to `ExecStart`. Keep the full three-capability set if enforcing via LSM deny hooks.

## `syn4ps3-v2-ai-attacker.service` (Inline AI-Attacker XDP Defense)

Runs the calibrated defensive AI-attacker model (`testdata/v2_ai_attacker_model.json`, documented in `docs/AI_ATTACKER_MODEL.md`) inline on the ingress NIC. Defaults to **audit-only** (`SYN4PS3_POLICY_MASK=0x00`) so you can soak on production traffic first, then flip `SYN4PS3_POLICY_MASK=0x02` in `/etc/syn4ps3/v2-ai-attacker.env` to drop class `1` (`ai_attacker`). Pair with `syn4ps3-sys.service` (`--xdp-pin-dir /sys/fs/bpf/syn4ps3_v2`) for bidirectional host-to-XDP quarantine.

```bash
sudo cp testdata/v2_ai_attacker_model.json /etc/syn4ps3/v2_ai_attacker_model.json
sudo tee /etc/syn4ps3/v2-ai-attacker.env >/dev/null <<'EOF'
SYN4PS3_IFACE=eth0
SYN4PS3_XDP_MODE=driver
SYN4PS3_POLICY_MASK=0x00
SYN4PS3_CONF_THRESHOLD=224
SYN4PS3_ALLOWLIST_CIDRS=10.0.0.0/8,127.0.0.0/8
EOF
sudo cp deploy/systemd/syn4ps3-v2-ai-attacker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now syn4ps3-v2-ai-attacker.service
```
