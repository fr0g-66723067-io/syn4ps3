//go:build linux

package bpf

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"unsafe"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

func TestNormalizePeerKey(t *testing.T) {
	v4, err := NormalizePeerKey(netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatalf("NormalizePeerKey v4: %v", err)
	}
	var wantV4 SysPeerKey
	wantV4.Addr[10] = 0xff
	wantV4.Addr[11] = 0xff
	wantV4.Addr[12] = 192
	wantV4.Addr[13] = 0
	wantV4.Addr[14] = 2
	wantV4.Addr[15] = 10
	if v4 != wantV4 {
		t.Fatalf("v4 key = %x, want %x", v4.Addr, wantV4.Addr)
	}

	v6Addr := netip.MustParseAddr("2001:db8::1")
	v6, err := NormalizePeerKey(v6Addr)
	if err != nil {
		t.Fatalf("NormalizePeerKey v6: %v", err)
	}
	raw := v6Addr.As16()
	if v6.Addr != raw {
		t.Fatalf("v6 key = %x, want %x", v6.Addr, raw)
	}

	if _, err := NormalizePeerKey(netip.Addr{}); err == nil {
		t.Fatalf("NormalizePeerKey invalid addr returned nil error")
	}
}

func TestResolvePIDExeInode(t *testing.T) {
	if _, err := ResolvePIDExeInode(0); err == nil {
		t.Fatalf("ResolvePIDExeInode(0) returned nil error")
	}
	key, err := ResolvePIDExeInode(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("ResolvePIDExeInode(self): %v", err)
	}
	if key.Ino == 0 {
		t.Fatalf("ResolvePIDExeInode(self) returned zero inode: %+v", key)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	want, err := ResolveBinaryInode(exe)
	if err != nil {
		t.Fatalf("ResolveBinaryInode(%s): %v", exe, err)
	}
	if key != want {
		t.Fatalf("ResolvePIDExeInode(self)=%+v, ResolveBinaryInode(exe)=%+v", key, want)
	}
	if selfKey, serr := ResolveBinaryInode("/proc/self/exe"); serr != nil || selfKey != key {
		t.Fatalf("ResolveBinaryInode(/proc/self/exe)=%+v err=%v, want %+v", selfKey, serr, key)
	}
}

func TestTightenConfThresholdMonotonic(t *testing.T) {
	cases := []struct {
		name string
		cur  uint8
		bump uint8
		want uint8
	}{
		{"raise_below_cap", 80, 8, 88},
		{"clamp_to_cap", 216, 8, 220},
		{"at_cap_unchanged", 220, 8, 220},
		{"above_cap_unchanged", 224, 8, 224},
		{"max_unchanged", 255, 8, 255},
		{"zero_bump_unchanged", 100, 0, 100},
		{"zero_threshold_raises", 0, 8, 8},
	}
	for _, tc := range cases {
		if got := xdpTightenConfThreshold(tc.cur, tc.bump); got != tc.want {
			t.Errorf("%s: xdpTightenConfThreshold(%d, %d) = %d, want %d", tc.name, tc.cur, tc.bump, got, tc.want)
		}
	}
}

func TestSysStructSizes(t *testing.T) {
	if SysProcStateSize != 208 {
		t.Fatalf("SysProcStateSize = %d, want 208", SysProcStateSize)
	}
	if unsafe.Sizeof(sysv2SysProcState{}) != SysProcStateSize {
		t.Fatalf("sysv2SysProcState size = %d, want %d", unsafe.Sizeof(sysv2SysProcState{}), SysProcStateSize)
	}
	if unsafe.Sizeof(SysPeerKey{}) != 16 {
		t.Fatalf("SysPeerKey size = %d, want 16", unsafe.Sizeof(SysPeerKey{}))
	}
	if unsafe.Sizeof(SysSuspectPeer{}) != 16 {
		t.Fatalf("SysSuspectPeer size = %d, want 16", unsafe.Sizeof(SysSuspectPeer{}))
	}
	if unsafe.Sizeof(sysv2SysSuspectPeer{}) != 16 {
		t.Fatalf("sysv2SysSuspectPeer size = %d, want 16", unsafe.Sizeof(sysv2SysSuspectPeer{}))
	}
	if unsafe.Sizeof(SysCgroupPolicy{}) != 8 {
		t.Fatalf("SysCgroupPolicy size = %d, want 8", unsafe.Sizeof(SysCgroupPolicy{}))
	}
	var st SysStats
	st.FastFilterSkip = 1
	st.XDPPeerTaint = 1
	var ps sysv2SysProcState
	ps.EvalSkipStreak = 1
	ps.LastEvalRiskSig = 1
	if SysStatMax != 22 || SysStatFastFilterSkip != 20 || SysStatXDPPeerTaint != 21 {
		t.Fatalf("unexpected sys stat constants: max=%d skip=%d taint=%d",
			SysStatMax, SysStatFastFilterSkip, SysStatXDPPeerTaint)
	}
}

func TestCgroupPolicyToBPFSetsActiveFlag(t *testing.T) {
	raw := cgroupPolicyToBPF(SysCgroupPolicy{PolicyMask: 1, EnforceMode: SysEnforceLSM})
	if raw.Flags&SysCGPolicyFlagActive == 0 {
		t.Fatalf("Flags = %#x, want active bit %#x set", raw.Flags, SysCGPolicyFlagActive)
	}
	if raw.Flags != SysCGPolicyFlagActive {
		t.Fatalf("Flags = %#x, want %#x", raw.Flags, SysCGPolicyFlagActive)
	}
	if raw.PolicyMask != 1 || raw.EnforceMode != SysEnforceLSM {
		t.Fatalf("policy fields lost: %+v", raw)
	}
	withOther := cgroupPolicyToBPF(SysCgroupPolicy{Flags: 1 << 5})
	if withOther.Flags != SysCGPolicyFlagActive|(1<<5) {
		t.Fatalf("Flags = %#x, want %#x", withOther.Flags, SysCGPolicyFlagActive|(1<<5))
	}
}

func TestVerifySysAll(t *testing.T) {
	rep, err := VerifySysAll()
	if err != nil {
		t.Fatalf("VerifySysAll: %v", err)
	}
	if !rep.HasBTF || !rep.HasBTFExt {
		t.Fatalf("missing BTF metadata: .BTF=%v .BTF.ext=%v", rep.HasBTF, rep.HasBTFExt)
	}
	if len(rep.Programs) != 24 {
		t.Fatalf("program count = %d, want 24", len(rep.Programs))
	}
	for _, p := range rep.Programs {
		if p.FloatOps != 0 {
			t.Fatalf("program %s float_ops = %d, want 0", p.Name, p.FloatOps)
		}
		if !hasBPFVerifyCap() {
			continue
		}
		if !p.VerifiedInKernel {
			if !HasBPFLSM() && strings.HasPrefix(p.Name, "sys_lsm_") {
				continue
			}
			t.Fatalf("program %s not verified in kernel", p.Name)
		}
		if p.StackDepthBytes > 512 {
			t.Fatalf("program %s stack depth %d > 512", p.Name, p.StackDepthBytes)
		}
		if p.ProcessedInsns <= 0 {
			t.Fatalf("program %s processed insns %d <= 0", p.Name, p.ProcessedInsns)
		}
	}
}

func TestSysLoadAttachAuditSmoke(t *testing.T) {
	if !hasBPFVerifyCap() {
		t.Skip("skipping sys load/attach smoke (requires root/CAP_BPF)")
	}
	model, err := nn.LoadV2JSON("../../testdata/v2_sys_model.json")
	if err != nil {
		// Fall back to training only if the pre-trained fixture is absent.
		model, _, err = nn.TrainV2SysModel(2026, 20)
		if err != nil {
			t.Fatalf("TrainV2SysModel: %v", err)
		}
	}
	runner, err := LoadAndAttachSys(SysLoadOptions{
		Models: map[uint8]nn.V2Model{0: model},
		Ctrl: SysCtrl{
			EnforceMode: SysEnforceAudit,
		},
	})
	if err != nil {
		t.Fatalf("LoadAndAttachSys: %v", err)
	}
	defer runner.Close()

	if runner.LSMAttached() {
		t.Fatalf("LSMAttached true for audit-only load")
	}
	stats, err := runner.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.ConfThreshold != 220 {
		t.Fatalf("default ConfThreshold = %d, want 220", stats.ConfThreshold)
	}
	if err := runner.SetCtrl(0, SysCtrl{EnforceMode: SysEnforceAudit, ConfThreshold: 180}); err != nil {
		t.Fatalf("SetCtrl: %v", err)
	}

	if _, err := runner.ListProcs(); err != nil {
		t.Fatalf("ListProcs: %v", err)
	}

	if err := runner.AddAllowComm("sys-smoke-test"); err != nil {
		t.Fatalf("AddAllowComm: %v", err)
	}
	snap, err := runner.ListAllowlist()
	if err != nil {
		t.Fatalf("ListAllowlist: %v", err)
	}
	found := false
	for _, c := range snap.Comms {
		if c == "sys-smoke-test" {
			found = true
		}
	}
	if !found {
		t.Fatalf("added comm not in allowlist: %v", snap.Comms)
	}
	if err := runner.DelAllowComm("sys-smoke-test"); err != nil {
		t.Fatalf("DelAllowComm: %v", err)
	}

	selfPath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ino, err := ResolveBinaryInode(selfPath)
	if err != nil {
		t.Fatalf("ResolveBinaryInode(%s): %v", selfPath, err)
	}
	if ino.Ino == 0 {
		t.Fatalf("ResolveBinaryInode(%s) returned zero inode: %+v", selfPath, ino)
	}
	if err := runner.AddAllowInode(ino); err != nil {
		t.Fatalf("AddAllowInode: %v", err)
	}
	snap, err = runner.ListAllowlist()
	if err != nil {
		t.Fatalf("ListAllowlist after inode add: %v", err)
	}
	inoFound := false
	for _, k := range snap.Inodes {
		if k == ino {
			inoFound = true
		}
	}
	if !inoFound {
		t.Fatalf("added inode not in allowlist: %v", snap.Inodes)
	}
	if err := runner.DelAllowInode(ino); err != nil {
		t.Fatalf("DelAllowInode: %v", err)
	}

	next, err := runner.HotSwapModel(0, model)
	if err != nil {
		t.Fatalf("HotSwapModel: %v", err)
	}
	if next != 1 {
		t.Fatalf("HotSwapModel slot = %d, want 1", next)
	}
	if err := runner.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
