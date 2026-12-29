#!/usr/bin/env bash
# Manage an isolated 2-VM (source + target) QEMU/KVM benign web-framework lab in .vmlab-web/
# without touching the operator's .vmlab/ AOF study disks.
#
# Topology (identical data-plane addressing to scripts/vmlab.sh, distinct host ports & VM_DIR):
#   - VM_DIR: .vmlab-web/ (thin qcow2 overlays over /tmp/syn4ps3-vm-cache/noble-server-cloudimg-amd64.img)
#   - Management SSH ports: source=127.0.0.1:2231, target=127.0.0.1:2232
#   - Data-plane L2 socket: 127.0.0.1:19430 (virtio-net-pci with GSO/TSO/UFO/mrg_rxbuf off)
#   - Data-plane eth-lab:
#       source: 10.99.42.10/24 (+ aliases .11..15 for 6 independent benign profiles)
#       target: 10.99.42.20/24 (Nginx TLS/HTTP2 :443 + :80 redirect + Flask/Gunicorn + SSH :22)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export VM_DIR="${VM_WEB_DIR:-${ROOT_DIR}/.vmlab-web}"
export VM_SOURCE_SSH_PORT="${VM_WEB_SOURCE_SSH_PORT:-2231}"
export VM_TARGET_SSH_PORT="${VM_WEB_TARGET_SSH_PORT:-2232}"
export VM_LINK_PORT="${VM_WEB_LINK_PORT:-19430}"
export VM_MEM_MB="${VM_WEB_MEM_MB:-2048}"
export VM_CPUS="${VM_WEB_CPUS:-2}"
export VM_DISK_SIZE="${VM_WEB_DISK_SIZE:-12G}"
export VM_USER="${VM_USER:-lab}"
export VM_SOURCE_IP="${VM_SOURCE_IP:-10.99.42.10}"
export VM_TARGET_IP="${VM_TARGET_IP:-10.99.42.20}"

VMLAB="${ROOT_DIR}/scripts/vmlab.sh"
KEY_PATH="${VM_DIR}/id_ed25519"
CAPTURES_DIR="${VM_DIR}/captures"

SSH_OPTS=(
  -i "${KEY_PATH}"
  -o BatchMode=yes
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=5
  -o LogLevel=ERROR
)

ssh_source() {
  ssh "${SSH_OPTS[@]}" -p "${VM_SOURCE_SSH_PORT}" "${VM_USER}@127.0.0.1" "$@"
}

ssh_target() {
  ssh "${SSH_OPTS[@]}" -p "${VM_TARGET_SSH_PORT}" "${VM_USER}@127.0.0.1" "$@"
}

scp_to_target() {
  scp "${SSH_OPTS[@]}" -P "${VM_TARGET_SSH_PORT}" "$1" "${VM_USER}@127.0.0.1:$2"
}

scp_to_source() {
  scp "${SSH_OPTS[@]}" -P "${VM_SOURCE_SSH_PORT}" "$1" "${VM_USER}@127.0.0.1:$2"
}

scp_from_target() {
  scp "${SSH_OPTS[@]}" -P "${VM_TARGET_SSH_PORT}" "${VM_USER}@127.0.0.1:$1" "$2"
}

cmd_provision() {
  echo "[vmlab-web] Provisioning target VM (${VM_TARGET_IP}) with Nginx TLS/HTTP2 + Flask/Gunicorn..."
  scp_to_target "${ROOT_DIR}/scripts/benign_web_app.py" "/tmp/benign_web_app.py"
  ssh_target "sudo bash -s" <<'REMOTE_TARGET'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nginx openssl tcpdump python3-flask gunicorn curl >/dev/null

mkdir -p /opt/syn4ps3-web/static /etc/nginx/ssl
install -m 0755 /tmp/benign_web_app.py /opt/syn4ps3-web/app.py
rm -f /tmp/benign_web_app.py

# Static assets of varied sizes (CSS, JS, SVG, 192KB binary bundle)
cat > /opt/syn4ps3-web/static/app.css <<'CSS'
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1b2430; background: #f8fafc; }
header { display: flex; gap: 1rem; align-items: center; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.75rem; }
nav a { margin-right: 1rem; text-decoration: none; color: #0f4c81; }
table { border-collapse: collapse; width: 100%; }
td, th { border: 1px solid #cbd5e1; padding: 0.4rem 0.6rem; }
CSS

cat > /opt/syn4ps3-web/static/app.js <<'JS'
document.addEventListener("DOMContentLoaded", () => {
  fetch("/api/v1/items?limit=5").then(r => r.json()).catch(() => {});
});
JS

cat > /opt/syn4ps3-web/static/logo.svg <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">
  <rect width="32" height="32" rx="6" fill="#0f4c81"/><circle cx="16" cy="16" r="8" fill="#38bdf8"/>
</svg>
SVG

if [[ ! -s /opt/syn4ps3-web/static/bundle.bin ]]; then
  dd if=/dev/urandom of=/opt/syn4ps3-web/static/bundle.bin bs=1024 count=192 status=none
fi

if [[ ! -s /etc/nginx/ssl/lab.crt ]]; then
  openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
    -keyout /etc/nginx/ssl/lab.key -out /etc/nginx/ssl/lab.crt \
    -subj "/CN=10.99.42.20" -addext "subjectAltName=IP:10.99.42.20" 2>/dev/null
  chmod 0600 /etc/nginx/ssl/lab.key
fi

cat > /etc/systemd/system/syn4ps3-benign-web.service <<'UNIT'
[Unit]
Description=Syn4ps3 Benign Baseline Flask Web App
After=network.target

[Service]
WorkingDirectory=/opt/syn4ps3-web
ExecStart=/usr/bin/gunicorn --workers 4 --threads 4 --bind 127.0.0.1:8000 app:app
Restart=always

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/nginx/sites-available/syn4ps3-benign <<'NGINX'
server {
    listen 80 default_server;
    server_name _;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2 default_server;
    server_name _;

    ssl_certificate     /etc/nginx/ssl/lab.crt;
    ssl_certificate_key /etc/nginx/ssl/lab.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    client_max_body_size 4m;

    location /static/ {
        alias /opt/syn4ps3-web/static/;
        expires 5m;
    }

    location /api/v1/events {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
NGINX

rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/syn4ps3-benign /etc/nginx/sites-enabled/syn4ps3-benign

systemctl daemon-reload
systemctl enable --now syn4ps3-benign-web.service
nginx -t >/dev/null
systemctl restart nginx
ethtool -K eth-lab gro off lro off tso off gso off 2>/dev/null || true
REMOTE_TARGET

  echo "[vmlab-web] Provisioning source VM (${VM_SOURCE_IP} + aliases .11..15) with benign traffic generator..."
  scp_to_source "${ROOT_DIR}/scripts/benign_traffic_gen.py" "/tmp/benign_traffic_gen.py"
  ssh_source "sudo bash -s" <<'REMOTE_SOURCE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl python3 iputils-ping >/dev/null

mkdir -p /opt/syn4ps3-gen
install -m 0755 /tmp/benign_traffic_gen.py /opt/syn4ps3-gen/benign_traffic_gen.py
rm -f /tmp/benign_traffic_gen.py

for ip in 10.99.42.11 10.99.42.12 10.99.42.13 10.99.42.14 10.99.42.15; do
  ip addr replace "${ip}/24" dev eth-lab
done
ethtool -K eth-lab gro off lro off tso off gso off 2>/dev/null || true
REMOTE_SOURCE

  echo "[vmlab-web] Verifying HTTPS/HTTP2 end-to-end healthcheck (${VM_SOURCE_IP} -> https://${VM_TARGET_IP}/healthz)..."
  ssh_source "curl -ksS --http2 --interface ${VM_SOURCE_IP} https://${VM_TARGET_IP}/healthz && echo"
  echo "[vmlab-web] PROVISIONED AND HEALTHY."
}

cmd_capture_benign() {
  local duration="${BENIGN_CAPTURE_DURATION:-45}"
  local session="${BENIGN_CAPTURE_SESSION:-session01}"
  local profiles_spec="${BENIGN_CAPTURE_PROFILES:-browser_h2,api_burst,multi_service,nat_pool,hard_negatives,sse_keepalive}"
  mkdir -p "${CAPTURES_DIR}"

  # Ensure aliases exist on source even after a VM reboot.
  ssh_source "sudo bash -c 'for ip in 10.99.42.11 10.99.42.12 10.99.42.13 10.99.42.14 10.99.42.15; do ip addr replace \"\${ip}/24\" dev eth-lab; done'"

  IFS=',' read -ra prof_list <<< "${profiles_spec}"
  for prof in "${prof_list[@]}"; do
    prof="$(echo "${prof}" | xargs)"
    [[ -z "${prof}" ]] && continue
    local remote_pcap="/tmp/${prof}__${session}.pcap"
    local local_pcap="${CAPTURES_DIR}/${prof}__${session}.pcap"
    echo "[vmlab-web] Capturing ingress-only benign profile=${prof} (${duration}s) -> ${local_pcap}..."

    ssh_target "sudo rm -f '${remote_pcap}' /tmp/tcpdump.pid && sudo bash -c 'nohup tcpdump -i eth-lab -s 0 -n -w \"${remote_pcap}\" \"dst host ${VM_TARGET_IP}\" >/dev/null 2>&1 & echo \$! > /tmp/tcpdump.pid'"
    sleep 1
    ssh_source "python3 /opt/syn4ps3-gen/benign_traffic_gen.py --target ${VM_TARGET_IP} --profiles ${prof} --duration ${duration}"
    sleep 1
    ssh_target "sudo bash -c 'if [[ -f /tmp/tcpdump.pid ]]; then kill -INT \$(cat /tmp/tcpdump.pid) 2>/dev/null || true; sleep 0.5; rm -f /tmp/tcpdump.pid; fi && chmod 0644 \"${remote_pcap}\"'"
    scp_from_target "${remote_pcap}" "${local_pcap}"
    ssh_target "sudo rm -f '${remote_pcap}'"
    ls -lh "${local_pcap}"
  done
  echo "[vmlab-web] All benign captures written to ${CAPTURES_DIR}"
}

cmd_capture_benign_parallel() {
  local duration="${BENIGN_CAPTURE_DURATION:-120}"
  local session="${BENIGN_CAPTURE_SESSION:-session03}"
  mkdir -p "${CAPTURES_DIR}"

  ssh_source "sudo bash -c 'for ip in 10.99.42.11 10.99.42.12 10.99.42.13 10.99.42.14 10.99.42.15; do ip addr replace \"\${ip}/24\" dev eth-lab; done'"

  echo "[vmlab-web] Starting 6 parallel per-IP ingress tcpdump captures on target (${duration}s, session=${session})..."
  ssh_target "sudo bash -s" <<REMOTE_START
set -euo pipefail
rm -f /tmp/tcpdump_*.pid /tmp/*__${session}.pcap
declare -A PROF_IPS=(
  [browser_h2]=10.99.42.10
  [api_burst]=10.99.42.11
  [multi_service]=10.99.42.12
  [nat_pool]=10.99.42.13
  [hard_negatives]=10.99.42.14
  [sse_keepalive]=10.99.42.15
)
for prof in "\${!PROF_IPS[@]}"; do
  sip="\${PROF_IPS[\$prof]}"
  nohup tcpdump -i eth-lab -s 0 -n -w "/tmp/\${prof}__${session}.pcap" "src host \${sip} and dst host ${VM_TARGET_IP}" >/dev/null 2>&1 &
  echo \$! > "/tmp/tcpdump_\${prof}.pid"
done
REMOTE_START

  sleep 1
  echo "[vmlab-web] Running all 6 benign profiles concurrently on source (${duration}s)..."
  ssh_source "python3 /opt/syn4ps3-gen/benign_traffic_gen.py --target ${VM_TARGET_IP} --profiles all --duration ${duration}"
  sleep 1

  ssh_target "sudo bash -s" <<REMOTE_STOP
set -euo pipefail
for pf in /tmp/tcpdump_*.pid; do
  [[ -f "\$pf" ]] || continue
  kill -INT "\$(cat "\$pf")" 2>/dev/null || true
done
sleep 1
rm -f /tmp/tcpdump_*.pid
chmod 0644 /tmp/*__${session}.pcap
REMOTE_STOP

  for prof in browser_h2 api_burst multi_service nat_pool hard_negatives sse_keepalive; do
    scp_from_target "/tmp/${prof}__${session}.pcap" "${CAPTURES_DIR}/${prof}__${session}.pcap"
    ls -lh "${CAPTURES_DIR}/${prof}__${session}.pcap"
  done
  ssh_target "sudo rm -f /tmp/*__${session}.pcap"
  echo "[vmlab-web] Parallel capture session=${session} complete -> ${CAPTURES_DIR}"
}

case "${1:-}" in
  up)
    "${VMLAB}" up
    ;;
  down)
    "${VMLAB}" down
    ;;
  clean)
    "${VMLAB}" clean
    ;;
  status)
    "${VMLAB}" status
    ;;
  isolate)
    "${VMLAB}" isolate
    ;;
  expose)
    "${VMLAB}" expose
    ;;
  ssh)
    shift
    "${VMLAB}" ssh "$@"
    ;;
  provision)
    cmd_provision
    ;;
  capture-benign)
    cmd_capture_benign
    ;;
  capture-benign-parallel)
    cmd_capture_benign_parallel
    ;;
  *)
    echo "usage: $0 {up|provision|capture-benign|capture-benign-parallel|status|down|clean|isolate|expose|ssh <source|target> [cmd...]}" >&2
    exit 2
    ;;
esac
