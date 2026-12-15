#!/bin/sh
# Artifact-level gate for syn4ps3 release binaries:
#   1. version reports cleanly
#   2. verify --json audits all 37 embedded CO-RE programs (.BTF/.BTF.ext, float_ops=0)
#   3. unprivileged loopback serve-udp + send round-trips bit-exact inference
set -eu
bin=${1:?usage: smoke.sh BINARY}
root=$(cd "$(dirname "$0")/../.." && pwd)

"$bin" version >/dev/null

# Audit all 37 embedded CO-RE eBPF programs (works unprivileged, no Clang/root needed).
verify_json=$("$bin" verify --json)
python3 - "$verify_json" <<'PY'
import json, sys
rep = json.loads(sys.argv[1])
total = 0
for key in ("v1", "v2", "plugins", "sys"):
    b = rep[key]
    assert b["has_btf"] and b["has_btf_ext"] and b["btf_bytes"] > 0 and b["btf_ext_bytes"] > 0, f"{key} missing BTF"
    for p in b["programs"]:
        assert p["bytecode_insns"] > 0 and p["float_ops"] == 0, f"bad program {p}"
        total += 1
assert total == 37, f"expected 37 embedded programs, got {total}"
PY

# Unprivileged loopback userspace UDP round-trip with bit-exact parity check.
port=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); print(p)')
"$bin" serve-udp --listen "127.0.0.1:$port" --weights "$root/testdata/weights_trained.json" >/dev/null 2>&1 &
srv_pid=$!
trap 'kill "$srv_pid" 2>/dev/null || true; wait "$srv_pid" 2>/dev/null || true' EXIT

# Wait up to 2s for loopback server to respond.
ok=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
	if "$bin" send --addr "127.0.0.1:$port" \
		--samples "$root/testdata/samples_trained.json" \
		--weights "$root/testdata/weights_trained.json" \
		--timeout 150ms --retries 2 >/dev/null 2>&1; then
		ok=1
		break
	fi
	sleep 0.1
done
[ "$ok" -eq 1 ] || { echo "smoke: serve-udp + send parity check failed" >&2; exit 1; }
echo "   verify (37 CO-RE programs, BTF ok, float_ops=0) + loopback serve-udp/send bit-exact ok"
