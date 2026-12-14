# Hardened Linux `systemd` Deployment Templates

These units run `syn4ps3 v2-serve` or `syn4ps3 swarm-node` as a dedicated unprivileged system user with only `CAP_BPF` and `CAP_NET_ADMIN` (no full `root`), read-only `/etc/syn4ps3`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, and local-only Prometheus `/metrics`.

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
sudo tee /etc/syn4ps3/v2.env >/dev/null <<'EOF'
SYN4PS3_IFACE=eth0
SYN4PS3_XDP_MODE=driver
SYN4PS3_POLICY_MASK=0x06
EOF

# 4. Install unit and start
sudo cp deploy/systemd/syn4ps3-v2.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now syn4ps3-v2.service

# 5. Verify health and Prometheus metrics
curl -fsS http://127.0.0.1:9108/healthz
curl -fsS http://127.0.0.1:9108/metrics | head -n 20
```

> **Note on `/sys/fs/bpf`**: Ensure `bpffs` is mounted (`mount | grep /sys/fs/bpf`) and writable by `syn4ps3` (or pre-create `/sys/fs/bpf/syn4ps3_v2` owned by `syn4ps3:syn4ps3`).
