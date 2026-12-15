//go:build linux

package bpf

import (
	"os"
	"testing"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

func TestVerifySysAll(t *testing.T) {
	rep, err := VerifySysAll()
	if err != nil {
		t.Fatalf("VerifySysAll: %v", err)
	}
	if !rep.HasBTF || !rep.HasBTFExt {
		t.Fatalf("missing BTF metadata: .BTF=%v .BTF.ext=%v", rep.HasBTF, rep.HasBTFExt)
	}
	if len(rep.Programs) != 23 {
		t.Fatalf("program count = %d, want 23", len(rep.Programs))
	}
	for _, p := range rep.Programs {
		if p.FloatOps != 0 {
			t.Fatalf("program %s float_ops = %d, want 0", p.Name, p.FloatOps)
		}
		if !hasBPFVerifyCap() {
			continue
		}
		if !p.VerifiedInKernel {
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
