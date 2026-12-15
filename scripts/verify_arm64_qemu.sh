#!/usr/bin/env bash
# Boot a real Linux aarch64 kernel under qemu-system-aarch64 with a minimal static
# Go initramfs to verify all 37 CO-RE eBPF programs against the real arm64 Linux
# kernel eBPF verifier + arm64 BPF JIT + BPF_PROG_TEST_RUN (v1, v2, IPv6, plugins, sys).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="${QEMU_AARCH64:-qemu-system-aarch64}"
CACHE_DIR="${ARM64_CACHE_DIR:-/tmp/syn4ps3-arm64-cache}"
KERNEL_URL="${ARM64_KERNEL_URL:-https://cloud-images.ubuntu.com/noble/current/unpacked/noble-server-cloudimg-arm64-vmlinuz-generic}"
KERNEL_PATH="${ARM64_KERNEL:-${CACHE_DIR}/vmlinuz-arm64}"
TIMEOUT_SECS="${ARM64_TIMEOUT:-900}"

command -v "${QEMU}" >/dev/null 2>&1 || { echo "error: ${QEMU} not found" >&2; exit 1; }
command -v cpio >/dev/null 2>&1 || { echo "error: cpio not found" >&2; exit 1; }

mkdir -p "${CACHE_DIR}"
if [[ ! -s "${KERNEL_PATH}" ]]; then
  echo "[arm64] Downloading Ubuntu 24.04 arm64 BTF-enabled kernel..."
  curl -fsSL -o "${KERNEL_PATH}.tmp" "${KERNEL_URL}"
  mv "${KERNEL_PATH}.tmp" "${KERNEL_PATH}"
fi

BOOT_KERNEL="${KERNEL_PATH}"
if head -c 2 "${KERNEL_PATH}" | od -An -tx1 | grep -q "1f 8b"; then
  BOOT_KERNEL="${KERNEL_PATH}.Image"
  if [[ ! -s "${BOOT_KERNEL}" ]]; then
    echo "[arm64] Decompressing gzipped arm64 kernel Image..."
    gzip -dc "${KERNEL_PATH}" > "${BOOT_KERNEL}.tmp"
    mv "${BOOT_KERNEL}.tmp" "${BOOT_KERNEL}"
  fi
fi

WORK="$(mktemp -d /tmp/syn4ps3-arm64-run.XXXXXX)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/rootfs/proc" "${WORK}/rootfs/sys" "${WORK}/rootfs/dev" "${WORK}/rootfs/tmp" "${WORK}/rootfs/work/internal/bpf" "${WORK}/initpkg"
cp -r "${ROOT_DIR}/testdata" "${WORK}/rootfs/work/testdata"

cat > "${WORK}/initpkg/main.go" <<'EOF'
package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

func mustMount(src, dst, fstype string, flags uintptr) {
	_ = os.MkdirAll(dst, 0o755)
	if err := syscall.Mount(src, dst, fstype, flags, ""); err != nil {
		fmt.Printf("[arm64-init] mount %s -> %s (%s): %v\n", src, dst, fstype, err)
	}
}

func runInDir(dir, name string, args ...string) int {
	fmt.Printf("[arm64-init] === RUN: %s %v ===\n", name, args)
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Printf("[arm64-init] FAILED (%s): %v\n", name, err)
		return 1
	}
	return 0
}

func main() {
	mustMount("proc", "/proc", "proc", 0)
	mustMount("sysfs", "/sys", "sysfs", 0)
	mustMount("devtmpfs", "/dev", "devtmpfs", 0)
	mustMount("bpffs", "/sys/fs/bpf", "bpf", 0)
	mustMount("tracefs", "/sys/kernel/tracing", "tracefs", 0)
	mustMount("securityfs", "/sys/kernel/security", "securityfs", 0)
	mustMount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0)

	if b, err := os.ReadFile("/proc/version"); err == nil {
		fmt.Printf("[arm64-init] /proc/version: %s", string(b))
	}
	if st, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		fmt.Printf("[arm64-init] /sys/kernel/btf/vmlinux present (%d bytes)\n", st.Size())
	} else {
		fmt.Printf("[arm64-init] warning: /sys/kernel/btf/vmlinux: %v\n", err)
	}

	rc := 0
	if runInDir("/", "/syn4ps3", "version") != 0 {
		rc = 1
	}
	if runInDir("/", "/syn4ps3", "verify") != 0 {
		rc = 1
	}
	if runInDir("/work/internal/bpf", "/bpf.test", "-test.v", "-test.count=1", "-test.timeout=15m") != 0 {
		rc = 1
	}

	if rc == 0 {
		fmt.Println("ARM64_KERNEL_PROOF_OK")
	} else {
		fmt.Println("ARM64_KERNEL_PROOF_FAILED")
	}
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
}
EOF

echo "[arm64] Cross-compiling static linux/arm64 syn4ps3, bpf.test, and init..."
(cd "${ROOT_DIR}" && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o "${WORK}/rootfs/syn4ps3" ./cmd/syn4ps3)
(cd "${ROOT_DIR}" && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o "${WORK}/rootfs/bpf.test" ./internal/bpf)
(cd "${WORK}/initpkg" && go mod init arm64init >/dev/null 2>&1 && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "${WORK}/rootfs/init" .)
chmod +x "${WORK}/rootfs/init" "${WORK}/rootfs/syn4ps3" "${WORK}/rootfs/bpf.test"

echo "[arm64] Packing initramfs..."
(cd "${WORK}/rootfs" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "${WORK}/initramfs.cpio.gz")

echo "[arm64] Booting real Linux aarch64 kernel in ${QEMU} (timeout ${TIMEOUT_SECS}s)..."
LOG="${WORK}/serial.log"
timeout -k 5 "${TIMEOUT_SECS}" "${QEMU}" \
  -M virt -cpu max,pauth-impdef=on -smp 4 -m 1024 \
  -display none -serial stdio -monitor none -no-reboot \
  -kernel "${BOOT_KERNEL}" \
  -initrd "${WORK}/initramfs.cpio.gz" \
  -append "console=ttyAMA0 earlycon=pl011,0x09000000 loglevel=3 panic=-1 rdinit=/init" \
  </dev/null | tee "${LOG}" || true

tr -d '\r' < "${LOG}" | grep -q "^ARM64_KERNEL_PROOF_OK$" || {
  echo "error: arm64 kernel proof did not succeed" >&2
  exit 1
}
echo "[arm64] SUCCESS: All 37 CO-RE eBPF programs + BPF_PROG_TEST_RUN verified on real linux/arm64 kernel!"
