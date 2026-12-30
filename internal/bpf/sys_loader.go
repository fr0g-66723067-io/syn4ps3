//go:build linux

package bpf

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// HasBPFLSM reports whether the running kernel has the BPF LSM enabled by
// checking for the "bpf" token in /sys/kernel/security/lsm.
func HasBPFLSM() bool {
	raw, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, tok := range strings.Split(string(raw), ",") {
		if strings.TrimSpace(tok) == "bpf" {
			return true
		}
	}
	return false
}

// ResolveCgroupID returns the cgroup v2 ID for cgroupPath. On cgroup v2 the
// directory inode number is the exact bpf_get_current_cgroup_id() value.
func ResolveCgroupID(cgroupPath string) (uint64, error) {
	fi, err := os.Stat(cgroupPath)
	if err != nil {
		return 0, fmt.Errorf("stat cgroup path %q: %w", cgroupPath, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cgroup path %q: no inode metadata", cgroupPath)
	}
	return st.Ino, nil
}

// ResolveBinaryInode resolves path (following symlinks) and returns its
// (device, inode) key for the sys_allow_inode_map allowlist.
func ResolveBinaryInode(path string) (SysInodeKey, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return SysInodeKey{}, fmt.Errorf("eval symlinks %q: %w", path, err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return SysInodeKey{}, fmt.Errorf("stat %q: %w", resolved, err)
	}
	if !fi.Mode().IsRegular() {
		return SysInodeKey{}, fmt.Errorf("%q is not a regular file", resolved)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return SysInodeKey{}, fmt.Errorf("%q: no inode metadata", resolved)
	}
	return SysInodeKey{Dev: uint64(st.Dev), Ino: st.Ino}, nil
}

// ResolvePIDExeInode returns the (device, inode) key of the executable backing
// pid by stat'ing /proc/<pid>/exe directly. The kernel resolves the procfs
// magic link inside the target process's mount namespace, so containerized
// binaries work even when their paths do not exist in the host rootfs.
func ResolvePIDExeInode(pid uint32) (SysInodeKey, error) {
	if pid == 0 {
		return SysInodeKey{}, errors.New("pid must be non-zero")
	}
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	fi, err := os.Stat(exe)
	if err != nil {
		return SysInodeKey{}, fmt.Errorf("stat %q: %w", exe, err)
	}
	if !fi.Mode().IsRegular() {
		return SysInodeKey{}, fmt.Errorf("%q is not a regular file", exe)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return SysInodeKey{}, fmt.Errorf("%q: no inode metadata", exe)
	}
	return SysInodeKey{Dev: uint64(st.Dev), Ino: st.Ino}, nil
}

// SysRunner manages the sys behavioral tracer's BPF programs, maps and links.
type SysRunner struct {
	objs           sysv2Objects
	links          []link.Link
	pinDir         string
	lsmAttached    bool
	fentryAttached bool
	closeOnce      sync.Once
	closeErr       error
}

func sysModelToBPF(m nn.V2Model) sysv2V2Model {
	return sysv2V2Model{
		W1:     m.W1,
		B1:     m.B1,
		W2:     m.W2,
		B2:     m.B2,
		W3:     m.W3,
		B3:     m.B3,
		Shift1: m.Shift1,
		Shift2: m.Shift2,
		Shift3: m.Shift3,
		Flags:  m.Flags,
	}
}

func sysLutsToBPF(l nn.V2LUTs) sysv2V2Luts {
	return sysv2V2Luts{
		ActLut: l.ActLUT,
		ExpLut: l.ExpLUT,
	}
}

func sysCtrlToBPF(c SysCtrl) sysv2SysCtrl {
	return sysv2SysCtrl{
		ActiveSlot:    c.ActiveSlot,
		PolicyMask:    c.PolicyMask,
		SelfTgid:      c.SelfTgid,
		Flags:         c.Flags,
		ScopeCgroupId: c.ScopeCgroupID,
		EnforceMode:   c.EnforceMode,
		EvalStride:    c.EvalStride,
		ConfThreshold: c.ConfThreshold,
		ActiveModelId: c.ActiveModelID,
	}
}

func sysCtrlFromBPF(b sysv2SysCtrl) SysCtrl {
	return SysCtrl{
		ActiveSlot:    b.ActiveSlot,
		PolicyMask:    b.PolicyMask,
		SelfTgid:      b.SelfTgid,
		Flags:         b.Flags,
		ScopeCgroupID: b.ScopeCgroupId,
		EnforceMode:   b.EnforceMode,
		EvalStride:    b.EvalStride,
		ConfThreshold: b.ConfThreshold,
		ActiveModelID: b.ActiveModelId,
	}
}

func sysCommKey(comm string) sysv2SysCommKey {
	var k sysv2SysCommKey
	b := []byte(comm)
	if len(b) > SysCommLen {
		b = b[:SysCommLen]
	}
	for i, c := range b {
		k.Comm[i] = int8(c)
	}
	return k
}

func sysCommFromKey(k sysv2SysCommKey) string {
	b := make([]byte, SysCommLen)
	for i, c := range k.Comm {
		b[i] = byte(c)
	}
	return trimCString(b)
}

// sysv2Tier1Objects is a reduced load target used when BPF LSM programs are
// not requested (or the kernel lacks CONFIG_BPF_LSM) so those programs are
// never handed to the kernel verifier.
type sysv2Tier1Objects struct {
	SysAllowCgroupMap *ebpf.Map `ebpf:"sys_allow_cgroup_map"`
	SysAllowCommMap   *ebpf.Map `ebpf:"sys_allow_comm_map"`
	SysAllowInodeMap  *ebpf.Map `ebpf:"sys_allow_inode_map"`
	SysAllowPidMap    *ebpf.Map `ebpf:"sys_allow_pid_map"`
	SysCgPolicyMap    *ebpf.Map `ebpf:"sys_cg_policy_map"`
	SysCgroupMap      *ebpf.Map `ebpf:"sys_cgroup_map"`
	SysCtrlMap        *ebpf.Map `ebpf:"sys_ctrl_map"`
	SysEventsRb       *ebpf.Map `ebpf:"sys_events_rb"`
	SysLutMap         *ebpf.Map `ebpf:"sys_lut_map"`
	SysModelMap       *ebpf.Map `ebpf:"sys_model_map"`
	SysProcMap        *ebpf.Map `ebpf:"sys_proc_map"`
	SysSamplesRb      *ebpf.Map `ebpf:"sys_samples_rb"`
	SysScratchMap     *ebpf.Map `ebpf:"sys_scratch_map"`
	SysStatsMap       *ebpf.Map `ebpf:"sys_stats_map"`
	SysSuspectPeerMap *ebpf.Map `ebpf:"sys_suspect_peer_map"`

	SysFentryCommitCreds *ebpf.Program `ebpf:"sys_fentry_commit_creds"`
	SysTpBpf             *ebpf.Program `ebpf:"sys_tp_bpf"`
	SysTpExec            *ebpf.Program `ebpf:"sys_tp_exec"`
	SysTpExit            *ebpf.Program `ebpf:"sys_tp_exit"`
	SysTpFork            *ebpf.Program `ebpf:"sys_tp_fork"`
	SysTpIoUring         *ebpf.Program `ebpf:"sys_tp_io_uring"`
	SysTpIoUringSubmit   *ebpf.Program `ebpf:"sys_tp_io_uring_submit"`
	SysTpMemfdCreate     *ebpf.Program `ebpf:"sys_tp_memfd_create"`
	SysTpMprotect        *ebpf.Program `ebpf:"sys_tp_mprotect"`
	SysTpProcessVmWritev *ebpf.Program `ebpf:"sys_tp_process_vm_writev"`
	SysTpPtrace          *ebpf.Program `ebpf:"sys_tp_ptrace"`
	SysTpSetns           *ebpf.Program `ebpf:"sys_tp_setns"`
	SysTpSignal          *ebpf.Program `ebpf:"sys_tp_signal"`
	SysTpUnshare         *ebpf.Program `ebpf:"sys_tp_unshare"`
	SysTpUserfaultfd     *ebpf.Program `ebpf:"sys_tp_userfaultfd"`
}

var sysLSMPrograms = []string{
	sysv2ProgSysLsmBprm,
	sysv2ProgSysLsmMprotect,
	sysv2ProgSysLsmMmap,
	sysv2ProgSysLsmSetuid,
	sysv2ProgSysLsmPtrace,
	sysv2ProgSysLsmFileOpen,
	sysv2ProgSysLsmSocketConnect,
	sysv2ProgSysLsmBpf,
	sysv2ProgSysLsmKmod,
}

func loadSysv2Tier1() (sysv2Tier1Objects, error) {
	var t sysv2Tier1Objects
	spec, err := loadSysv2()
	if err != nil {
		return t, err
	}
	for _, name := range sysLSMPrograms {
		delete(spec.Programs, name)
	}
	if err := spec.LoadAndAssign(&t, nil); err != nil {
		return sysv2Tier1Objects{}, err
	}
	return t, nil
}

func (o *sysv2Objects) assignTier1(t sysv2Tier1Objects) {
	o.SysAllowCgroupMap = t.SysAllowCgroupMap
	o.SysAllowCommMap = t.SysAllowCommMap
	o.SysAllowInodeMap = t.SysAllowInodeMap
	o.SysAllowPidMap = t.SysAllowPidMap
	o.SysCgPolicyMap = t.SysCgPolicyMap
	o.SysCgroupMap = t.SysCgroupMap
	o.SysCtrlMap = t.SysCtrlMap
	o.SysEventsRb = t.SysEventsRb
	o.SysLutMap = t.SysLutMap
	o.SysModelMap = t.SysModelMap
	o.SysProcMap = t.SysProcMap
	o.SysSamplesRb = t.SysSamplesRb
	o.SysScratchMap = t.SysScratchMap
	o.SysStatsMap = t.SysStatsMap
	o.SysSuspectPeerMap = t.SysSuspectPeerMap
	o.SysFentryCommitCreds = t.SysFentryCommitCreds
	o.SysTpBpf = t.SysTpBpf
	o.SysTpExec = t.SysTpExec
	o.SysTpExit = t.SysTpExit
	o.SysTpFork = t.SysTpFork
	o.SysTpIoUring = t.SysTpIoUring
	o.SysTpIoUringSubmit = t.SysTpIoUringSubmit
	o.SysTpMemfdCreate = t.SysTpMemfdCreate
	o.SysTpMprotect = t.SysTpMprotect
	o.SysTpProcessVmWritev = t.SysTpProcessVmWritev
	o.SysTpPtrace = t.SysTpPtrace
	o.SysTpSetns = t.SysTpSetns
	o.SysTpSignal = t.SysTpSignal
	o.SysTpUnshare = t.SysTpUnshare
	o.SysTpUserfaultfd = t.SysTpUserfaultfd
}

// LoadAndAttachSys validates options, loads the sys tracer programs, populates
// LUT/model/control/allowlist maps, optionally pins maps, and attaches Tier-1
// tracepoint/fentry hooks plus optional Tier-2 BPF LSM hooks.
func LoadAndAttachSys(opts SysLoadOptions) (*SysRunner, error) {
	for mid, m := range opts.Models {
		if int(mid) >= SysMaxModels {
			return nil, fmt.Errorf("sys model_id %d >= %d", mid, SysMaxModels)
		}
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("sys model_id %d: %w", mid, err)
		}
	}

	ctrl := opts.Ctrl
	if opts.FastFilter {
		ctrl.Flags |= SysFlagFastFilter
	}
	if ctrl.ConfThreshold == 0 {
		ctrl.ConfThreshold = 220
	}
	if ctrl.EvalStride == 0 {
		ctrl.EvalStride = 1
	}
	if ctrl.SelfTgid == 0 {
		ctrl.SelfTgid = uint32(os.Getpid())
	}

	lsmSupported := HasBPFLSM()
	if (opts.RequireLSM || ctrl.EnforceMode == SysEnforceLSM) && !lsmSupported {
		return nil, fmt.Errorf("BPF LSM required but 'bpf' is not in /sys/kernel/security/lsm; enable CONFIG_BPF_LSM and boot with lsm=...,bpf")
	}
	useLSM := opts.EnableLSM && lsmSupported

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}

	var objs sysv2Objects
	if useLSM {
		if err := loadSysv2Objects(&objs, nil); err != nil {
			return nil, fmt.Errorf("load sysv2 objects: %w", err)
		}
	} else {
		t1, err := loadSysv2Tier1()
		if err != nil {
			return nil, fmt.Errorf("load sysv2 tier-1 objects: %w", err)
		}
		objs.assignTier1(t1)
	}

	fail := func(err error, links []link.Link) (*SysRunner, error) {
		for _, l := range links {
			_ = l.Close()
		}
		if opts.PinDir != "" {
			unpinSysMaps(opts.PinDir)
		}
		_ = objs.Close()
		return nil, err
	}

	// 1. Populate LUTs
	zero := uint32(0)
	luts := sysLutsToBPF(nn.DefaultV2LUTs())
	if err := objs.SysLutMap.Update(&zero, &luts, ebpf.UpdateAny); err != nil {
		return fail(fmt.Errorf("populate sys_lut_map: %w", err), nil)
	}

	// 2. Populate configured models into slot 0 of sys_model_map
	for mid, m := range opts.Models {
		slot0 := uint32(mid) * 2
		bm := sysModelToBPF(m)
		if err := objs.SysModelMap.Update(&slot0, &bm, ebpf.UpdateAny); err != nil {
			return fail(fmt.Errorf("init sys_model_map[%d]: %w", slot0, err), nil)
		}
	}

	// 3. Populate sys_ctrl_map[0..SysMaxModels-1]
	bc := sysCtrlToBPF(ctrl)
	for mid := uint32(0); mid < SysMaxModels; mid++ {
		k := mid
		if err := objs.SysCtrlMap.Update(&k, &bc, ebpf.UpdateAny); err != nil {
			return fail(fmt.Errorf("init sys_ctrl_map[%d]: %w", mid, err), nil)
		}
	}

	// 4. Populate initial allowlists
	for _, pid := range opts.AllowPIDs {
		k := pid
		v := uint8(1)
		if err := objs.SysAllowPidMap.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fail(fmt.Errorf("init sys_allow_pid_map[%d]: %w", pid, err), nil)
		}
	}
	for _, cgid := range opts.AllowCgroups {
		k := cgid
		v := uint8(1)
		if err := objs.SysAllowCgroupMap.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fail(fmt.Errorf("init sys_allow_cgroup_map[%d]: %w", cgid, err), nil)
		}
	}
	for _, comm := range opts.AllowComms {
		k := sysCommKey(comm)
		v := uint8(1)
		if err := objs.SysAllowCommMap.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fail(fmt.Errorf("init sys_allow_comm_map[%q]: %w", comm, err), nil)
		}
	}
	for _, inode := range opts.AllowInodes {
		k := sysv2SysInodeKey{Dev: inode.Dev, Ino: inode.Ino}
		v := uint8(1)
		if err := objs.SysAllowInodeMap.Update(&k, &v, ebpf.UpdateAny); err != nil {
			return fail(fmt.Errorf("init sys_allow_inode_map[%d:%d]: %w", inode.Dev, inode.Ino, err), nil)
		}
	}

	// 5. Pin maps if a pin directory was provided
	if opts.PinDir != "" {
		if err := pinSysMaps(objs.sysv2Maps, opts.PinDir); err != nil {
			return fail(err, nil)
		}
	}

	// 6. Attach Tier-1 programs
	var links []link.Link
	if l, err := link.Tracepoint("sched", "sched_process_fork", objs.SysTpFork, nil); err != nil {
		return fail(fmt.Errorf("attach sched/sched_process_fork: %w", err), links)
	} else {
		links = append(links, l)
	}
	if l, err := link.Tracepoint("sched", "sched_process_exec", objs.SysTpExec, nil); err != nil {
		return fail(fmt.Errorf("attach sched/sched_process_exec: %w", err), links)
	} else {
		links = append(links, l)
	}
	if l, err := link.Tracepoint("sched", "sched_process_exit", objs.SysTpExit, nil); err != nil {
		return fail(fmt.Errorf("attach sched/sched_process_exit: %w", err), links)
	} else {
		links = append(links, l)
	}
	if l, err := link.Tracepoint("signal", "signal_generate", objs.SysTpSignal, nil); err != nil {
		return fail(fmt.Errorf("attach signal/signal_generate: %w", err), links)
	} else {
		links = append(links, l)
	}
	if l, err := link.Tracepoint("io_uring", "io_uring_submit_req", objs.SysTpIoUringSubmit, nil); err != nil {
		// Kernels without CONFIG_IO_URING lack this tracepoint.
		if !errors.Is(err, os.ErrNotExist) {
			return fail(fmt.Errorf("attach io_uring/io_uring_submit_req: %w", err), links)
		}
	} else {
		links = append(links, l)
	}
	fentryAttached := false
	if l, err := link.AttachTracing(link.TracingOptions{Program: objs.SysFentryCommitCreds}); err != nil {
		// Minimal/virtualized kernels without CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS
		// (e.g. Alpine -virt) reject fentry trampolines with EBUSY/EOPNOTSUPP/ENOSYS.
		if !errors.Is(err, syscall.EBUSY) && !errors.Is(err, syscall.EOPNOTSUPP) &&
			!errors.Is(err, syscall.ENOSYS) && !errors.Is(err, ebpf.ErrNotSupported) {
			return fail(fmt.Errorf("attach fentry/commit_creds: %w", err), links)
		}
	} else {
		links = append(links, l)
		fentryAttached = true
	}
	tpAttach := []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"syscalls", "sys_enter_mprotect", objs.SysTpMprotect},
		{"syscalls", "sys_enter_memfd_create", objs.SysTpMemfdCreate},
		{"syscalls", "sys_enter_ptrace", objs.SysTpPtrace},
		{"syscalls", "sys_enter_unshare", objs.SysTpUnshare},
		{"syscalls", "sys_enter_bpf", objs.SysTpBpf},
		{"syscalls", "sys_enter_userfaultfd", objs.SysTpUserfaultfd},
		{"syscalls", "sys_enter_setns", objs.SysTpSetns},
		{"syscalls", "sys_enter_io_uring_setup", objs.SysTpIoUring},
		{"syscalls", "sys_enter_process_vm_writev", objs.SysTpProcessVmWritev},
	}
	for _, a := range tpAttach {
		l, err := link.Tracepoint(a.group, a.name, a.prog, nil)
		if err != nil {
			// Minimal/older kernels may lack optional CONFIG_IO_URING or CONFIG_USERFAULTFD tracepoints.
			if (a.name == "sys_enter_io_uring_setup" || a.name == "sys_enter_userfaultfd") && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fail(fmt.Errorf("attach %s/%s: %w", a.group, a.name, err), links)
		}
		links = append(links, l)
	}

	// 7. Attach Tier-2 BPF LSM programs
	if useLSM {
		lsmProgs := []struct {
			name string
			prog *ebpf.Program
		}{
			{sysv2ProgSysLsmBprm, objs.SysLsmBprm},
			{sysv2ProgSysLsmMprotect, objs.SysLsmMprotect},
			{sysv2ProgSysLsmMmap, objs.SysLsmMmap},
			{sysv2ProgSysLsmSetuid, objs.SysLsmSetuid},
			{sysv2ProgSysLsmPtrace, objs.SysLsmPtrace},
			{sysv2ProgSysLsmFileOpen, objs.SysLsmFileOpen},
			{sysv2ProgSysLsmSocketConnect, objs.SysLsmSocketConnect},
			{sysv2ProgSysLsmBpf, objs.SysLsmBpf},
			{sysv2ProgSysLsmKmod, objs.SysLsmKmod},
		}
		for _, lp := range lsmProgs {
			l, err := link.AttachLSM(link.LSMOptions{Program: lp.prog})
			if err != nil {
				return fail(fmt.Errorf("attach LSM %s: %w", lp.name, err), links)
			}
			links = append(links, l)
		}
		var k0 uint32
		var live sysv2SysCtrl
		if err := objs.SysCtrlMap.Lookup(&k0, &live); err != nil {
			return fail(fmt.Errorf("lookup sys_ctrl_map[0] after LSM attach: %w", err), links)
		}
		live.Flags |= SysFlagLSMAttached
		if err := objs.SysCtrlMap.Update(&k0, &live, ebpf.UpdateAny); err != nil {
			return fail(fmt.Errorf("stamp SysFlagLSMAttached in sys_ctrl_map[0]: %w", err), links)
		}
	}

	return &SysRunner{
		objs:           objs,
		links:          links,
		pinDir:         opts.PinDir,
		lsmAttached:    useLSM,
		fentryAttached: fentryAttached,
	}, nil
}

// LSMAttached reports whether Tier-2 BPF LSM hooks are attached.
func (r *SysRunner) LSMAttached() bool { return r.lsmAttached }

// FentryAttached reports whether the Tier-1 fentry/commit_creds trampoline is attached.
func (r *SysRunner) FentryAttached() bool { return r.fentryAttached }

func (r *SysRunner) Stats() (SysStats, error) {
	s, err := readSysStats(r.objs.SysStatsMap, r.objs.SysCtrlMap)
	if err != nil {
		return s, err
	}
	s.LSMAttached = r.lsmAttached
	return s, nil
}

// HotSwapModel writes model into the inactive slot for modelID and flips
// ActiveSlot in sys_ctrl_map[modelID].
func (r *SysRunner) HotSwapModel(modelID uint8, model nn.V2Model) (uint32, error) {
	if int(modelID) >= SysMaxModels {
		return 0, fmt.Errorf("sys model_id %d out of range [0..%d]", modelID, SysMaxModels-1)
	}
	if err := model.Validate(); err != nil {
		return 0, err
	}
	mid := uint32(modelID)
	var ctrl sysv2SysCtrl
	if err := r.objs.SysCtrlMap.Lookup(&mid, &ctrl); err != nil {
		return 0, fmt.Errorf("lookup sys_ctrl_map[%d]: %w", modelID, err)
	}
	nextSlot := (ctrl.ActiveSlot & 1) ^ 1
	mapIdx := mid*2 + nextSlot
	bm := sysModelToBPF(model)
	if err := r.objs.SysModelMap.Update(&mapIdx, &bm, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("write sys_model_map[%d]: %w", mapIdx, err)
	}
	ctrl.ActiveSlot = nextSlot
	if err := r.objs.SysCtrlMap.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("flip sys_ctrl_map[%d]: %w", modelID, err)
	}
	return nextSlot, nil
}

func updateSysCtrlMap(cm *ebpf.Map, modelID uint8, ctrl SysCtrl) error {
	if int(modelID) >= SysMaxModels {
		return fmt.Errorf("sys model_id %d out of range [0..%d]", modelID, SysMaxModels-1)
	}
	mid := uint32(modelID)
	var existing sysv2SysCtrl
	if err := cm.Lookup(&mid, &existing); err != nil {
		return fmt.Errorf("lookup sys_ctrl_map[%d]: %w", modelID, err)
	}
	if ctrl.SelfTgid == 0 {
		ctrl.SelfTgid = existing.SelfTgid
	}
	ctrl.Flags = (ctrl.Flags &^ SysFlagLSMAttached) | (existing.Flags & SysFlagLSMAttached)
	bc := sysCtrlToBPF(ctrl)
	if err := cm.Update(&mid, &bc, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update sys_ctrl_map[%d]: %w", modelID, err)
	}
	return nil
}

// SetCtrl updates sys_ctrl_map[modelID], preserving SelfTgid when zero in input.
func (r *SysRunner) SetCtrl(modelID uint8, ctrl SysCtrl) error {
	return updateSysCtrlMap(r.objs.SysCtrlMap, modelID, ctrl)
}

func (r *SysRunner) AddAllowPID(pid uint32) error {
	k, v := pid, uint8(1)
	if err := r.objs.SysAllowPidMap.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("add allow pid %d: %w", pid, err)
	}
	return nil
}

func (r *SysRunner) DelAllowPID(pid uint32) error {
	k := pid
	if err := r.objs.SysAllowPidMap.Delete(&k); err != nil {
		return fmt.Errorf("delete allow pid %d: %w", pid, err)
	}
	return nil
}

func (r *SysRunner) AddAllowCgroup(cgid uint64) error {
	k, v := cgid, uint8(1)
	if err := r.objs.SysAllowCgroupMap.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("add allow cgroup %d: %w", cgid, err)
	}
	return nil
}

func (r *SysRunner) DelAllowCgroup(cgid uint64) error {
	k := cgid
	if err := r.objs.SysAllowCgroupMap.Delete(&k); err != nil {
		return fmt.Errorf("delete allow cgroup %d: %w", cgid, err)
	}
	return nil
}

func (r *SysRunner) AddAllowComm(comm string) error {
	return addAllowCommMap(r.objs.SysAllowCommMap, comm)
}

func (r *SysRunner) DelAllowComm(comm string) error {
	return delAllowCommMap(r.objs.SysAllowCommMap, comm)
}

func (r *SysRunner) AddAllowInode(key SysInodeKey) error {
	return addAllowInodeMap(r.objs.SysAllowInodeMap, key)
}

func (r *SysRunner) DelAllowInode(key SysInodeKey) error {
	return delAllowInodeMap(r.objs.SysAllowInodeMap, key)
}

func addAllowInodeMap(m *ebpf.Map, key SysInodeKey) error {
	k, v := sysv2SysInodeKey{Dev: key.Dev, Ino: key.Ino}, uint8(1)
	if err := m.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("add allow inode %d:%d: %w", key.Dev, key.Ino, err)
	}
	return nil
}

func delAllowInodeMap(m *ebpf.Map, key SysInodeKey) error {
	k := sysv2SysInodeKey{Dev: key.Dev, Ino: key.Ino}
	if err := m.Delete(&k); err != nil {
		return fmt.Errorf("delete allow inode %d:%d: %w", key.Dev, key.Ino, err)
	}
	return nil
}

func addAllowCommMap(m *ebpf.Map, comm string) error {
	k, v := sysCommKey(comm), uint8(1)
	if err := m.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("add allow comm %q: %w", comm, err)
	}
	return nil
}

func delAllowCommMap(m *ebpf.Map, comm string) error {
	k := sysCommKey(comm)
	if err := m.Delete(&k); err != nil {
		return fmt.Errorf("delete allow comm %q: %w", comm, err)
	}
	return nil
}

func listAllowlistMaps(pm, cm, mm, im *ebpf.Map) (SysAllowlistSnapshot, error) {
	var snap SysAllowlistSnapshot
	var pid uint32
	var v uint8
	it := pm.Iterate()
	for it.Next(&pid, &v) {
		snap.PIDs = append(snap.PIDs, pid)
	}
	if err := it.Err(); err != nil {
		return snap, fmt.Errorf("iterate sys_allow_pid_map: %w", err)
	}
	sort.Slice(snap.PIDs, func(i, j int) bool { return snap.PIDs[i] < snap.PIDs[j] })

	var cgid uint64
	it = cm.Iterate()
	for it.Next(&cgid, &v) {
		snap.Cgroups = append(snap.Cgroups, cgid)
	}
	if err := it.Err(); err != nil {
		return snap, fmt.Errorf("iterate sys_allow_cgroup_map: %w", err)
	}
	sort.Slice(snap.Cgroups, func(i, j int) bool { return snap.Cgroups[i] < snap.Cgroups[j] })

	var ck sysv2SysCommKey
	it = mm.Iterate()
	for it.Next(&ck, &v) {
		snap.Comms = append(snap.Comms, sysCommFromKey(ck))
	}
	if err := it.Err(); err != nil {
		return snap, fmt.Errorf("iterate sys_allow_comm_map: %w", err)
	}
	sort.Strings(snap.Comms)

	var ik sysv2SysInodeKey
	it = im.Iterate()
	for it.Next(&ik, &v) {
		snap.Inodes = append(snap.Inodes, SysInodeKey{Dev: ik.Dev, Ino: ik.Ino})
	}
	if err := it.Err(); err != nil {
		return snap, fmt.Errorf("iterate sys_allow_inode_map: %w", err)
	}
	sort.Slice(snap.Inodes, func(i, j int) bool {
		if snap.Inodes[i].Dev != snap.Inodes[j].Dev {
			return snap.Inodes[i].Dev < snap.Inodes[j].Dev
		}
		return snap.Inodes[i].Ino < snap.Inodes[j].Ino
	})
	return snap, nil
}

// ListAllowlist returns the current PID, cgroup, comm and inode allowlists.
func (r *SysRunner) ListAllowlist() (SysAllowlistSnapshot, error) {
	return listAllowlistMaps(r.objs.SysAllowPidMap, r.objs.SysAllowCgroupMap, r.objs.SysAllowCommMap, r.objs.SysAllowInodeMap)
}

func listProcsMap(pm *ebpf.Map) ([]SysProcEntry, error) {
	var out []SysProcEntry
	var key uint32
	var ps sysv2SysProcState
	it := pm.Iterate()
	for it.Next(&key, &ps) {
		comm := make([]byte, SysCommLen)
		for i, c := range ps.Comm {
			comm[i] = byte(c)
		}
		out = append(out, SysProcEntry{
			TGID:               ps.Tgid,
			PPID:               ps.Ppid,
			Comm:               trimCString(comm),
			StartEUID:          ps.StartEuid,
			LastEUID:           ps.LastEuid,
			CgroupID:           ps.CgroupId,
			EventCount:         ps.EventCount,
			Flags:              ps.Flags,
			SigsegvCount:       ps.SigsegvCount,
			MprotectExecCount:  ps.MprotectExecCount,
			MmapRWXCount:       ps.MmapRwxCount,
			PtraceCount:        ps.PtraceCount,
			SensitiveOpenCount: ps.SensitiveOpenCount,
			SockConnectCount:   ps.SockConnectCount,
			LastPred:           ps.LastPred,
			PredName:           SysClassName(ps.LastPred),
			LastConf:           ps.LastConf,
			LastVerdict:        ps.LastVerdict,
			EvalSkipStreak:     ps.EvalSkipStreak,
			LastEvalRiskSig:    ps.LastEvalRiskSig,
		})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate sys_proc_map: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TGID < out[j].TGID })
	return out, nil
}

// ListProcs returns the currently tracked processes.
func (r *SysRunner) ListProcs() ([]SysProcEntry, error) {
	return listProcsMap(r.objs.SysProcMap)
}

func watchSysRingbufMap(ctx context.Context, rbMap *ebpf.Map, decode func([]byte) bool) error {
	rd, err := ringbuf.NewReader(rbMap)
	if err != nil {
		return err
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !decode(rec.RawSample) {
			return nil
		}
	}
}

// WatchEvents streams decoded sys_event records from the live ring buffer.
func (r *SysRunner) WatchEvents(ctx context.Context, handler func(SysEvent) bool) error {
	return watchSysRingbufMap(ctx, r.objs.SysEventsRb, func(raw []byte) bool {
		ev, err := DecodeSysEvent(raw)
		if err != nil {
			return true
		}
		return handler(ev)
	})
}

// WatchSamples streams decoded sys_sample_event records from the live ring buffer.
func (r *SysRunner) WatchSamples(ctx context.Context, handler func(SysSampleEvent) bool) error {
	return watchSysRingbufMap(ctx, r.objs.SysSamplesRb, func(raw []byte) bool {
		ev, err := DecodeSysSampleEvent(raw)
		if err != nil {
			return true
		}
		return handler(ev)
	})
}

// Close detaches all hooks, unpins maps and closes the BPF objects exactly once.
func (r *SysRunner) Close() error {
	r.closeOnce.Do(func() {
		var firstErr error
		for _, l := range r.links {
			if err := l.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		r.links = nil
		if r.pinDir != "" {
			unpinSysMaps(r.pinDir)
		}
		if err := r.objs.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.closeErr = firstErr
	})
	return r.closeErr
}

func pinSysMaps(m sysv2Maps, pinDir string) error {
	if err := os.MkdirAll(pinDir, 0o755); err != nil {
		return err
	}
	entries := map[string]*ebpf.Map{
		sysv2MapSysModelMap:       m.SysModelMap,
		sysv2MapSysCtrlMap:        m.SysCtrlMap,
		sysv2MapSysLutMap:         m.SysLutMap,
		sysv2MapSysProcMap:        m.SysProcMap,
		sysv2MapSysAllowPidMap:    m.SysAllowPidMap,
		sysv2MapSysAllowCgroupMap: m.SysAllowCgroupMap,
		sysv2MapSysAllowCommMap:   m.SysAllowCommMap,
		sysv2MapSysAllowInodeMap:  m.SysAllowInodeMap,
		sysv2MapSysCgroupMap:      m.SysCgroupMap,
		sysv2MapSysCgPolicyMap:    m.SysCgPolicyMap,
		sysv2MapSysStatsMap:       m.SysStatsMap,
		sysv2MapSysSuspectPeerMap: m.SysSuspectPeerMap,
		sysv2MapSysEventsRb:       m.SysEventsRb,
		sysv2MapSysSamplesRb:      m.SysSamplesRb,
	}
	for name, bm := range entries {
		p := filepath.Join(pinDir, name)
		_ = os.Remove(p)
		if err := bm.Pin(p); err != nil {
			unpinSysMaps(pinDir)
			return fmt.Errorf("pin %s: %w", p, err)
		}
	}
	return nil
}

func unpinSysMaps(pinDir string) {
	for _, name := range []string{
		sysv2MapSysModelMap,
		sysv2MapSysCtrlMap,
		sysv2MapSysLutMap,
		sysv2MapSysProcMap,
		sysv2MapSysAllowPidMap,
		sysv2MapSysAllowCgroupMap,
		sysv2MapSysAllowCommMap,
		sysv2MapSysAllowInodeMap,
		sysv2MapSysCgroupMap,
		sysv2MapSysCgPolicyMap,
		sysv2MapSysStatsMap,
		sysv2MapSysSuspectPeerMap,
		sysv2MapSysEventsRb,
		sysv2MapSysSamplesRb,
	} {
		_ = os.Remove(filepath.Join(pinDir, name))
	}
	_ = os.Remove(pinDir)
}

func readSysStats(statsMap, ctrlMap *ebpf.Map) (SysStats, error) {
	sum := func(idx uint32) (uint64, error) {
		var perCPU []uint64
		if err := statsMap.Lookup(&idx, &perCPU); err != nil {
			return 0, err
		}
		var tot uint64
		for _, v := range perCPU {
			tot += v
		}
		return tot, nil
	}
	var s SysStats
	var err error
	if s.EventsTotal, err = sum(SysStatEventsTotal); err != nil {
		return s, err
	}
	if s.EvalCount, err = sum(SysStatEvalCount); err != nil {
		return s, err
	}
	if s.AlertCount, err = sum(SysStatAlertCount); err != nil {
		return s, err
	}
	if s.LSMDeny, err = sum(SysStatLSMDeny); err != nil {
		return s, err
	}
	if s.SigStop, err = sum(SysStatSigStop); err != nil {
		return s, err
	}
	if s.SigKill, err = sum(SysStatSigKill); err != nil {
		return s, err
	}
	if s.AllowlistSkip, err = sum(SysStatAllowlistSkip); err != nil {
		return s, err
	}
	if s.ReentrantSkip, err = sum(SysStatReentrantSkip); err != nil {
		return s, err
	}
	if s.RingEmit, err = sum(SysStatRingEmit); err != nil {
		return s, err
	}
	if s.RingDrop, err = sum(SysStatRingDrop); err != nil {
		return s, err
	}
	if s.SampleEmit, err = sum(SysStatSampleEmit); err != nil {
		return s, err
	}
	if s.SampleDrop, err = sum(SysStatSampleDrop); err != nil {
		return s, err
	}
	if s.CredDriftHits, err = sum(SysStatCredDriftHits); err != nil {
		return s, err
	}
	if s.MemAnomHits, err = sum(SysStatMemAnomHits); err != nil {
		return s, err
	}
	if s.ProcInsert, err = sum(SysStatProcInsert); err != nil {
		return s, err
	}
	if s.ProcExit, err = sum(SysStatProcExit); err != nil {
		return s, err
	}
	if s.ScopeBypass, err = sum(SysStatScopeBypass); err != nil {
		return s, err
	}
	if s.Err, err = sum(SysStatErr); err != nil {
		return s, err
	}
	if s.InodeAllowSkip, err = sum(SysStatInodeAllowSkip); err != nil {
		return s, err
	}
	if s.CgroupTaint, err = sum(SysStatCgroupTaint); err != nil {
		return s, err
	}
	if s.FastFilterSkip, err = sum(SysStatFastFilterSkip); err != nil {
		return s, err
	}
	if s.XDPPeerTaint, err = sum(SysStatXDPPeerTaint); err != nil {
		return s, err
	}

	var zero uint32
	var bc sysv2SysCtrl
	if err := ctrlMap.Lookup(&zero, &bc); err != nil {
		return s, fmt.Errorf("lookup sys_ctrl_map[0]: %w", err)
	}
	c := sysCtrlFromBPF(bc)
	s.ActiveSlot = c.ActiveSlot
	s.ActiveModelID = c.ActiveModelID
	s.EnforceMode = SysEnforceModeName(c.EnforceMode)
	s.ScopeCgroupID = c.ScopeCgroupID
	s.PolicyMask = c.PolicyMask
	s.ConfThreshold = c.ConfThreshold
	s.LSMAttached = (c.Flags & SysFlagLSMAttached) != 0
	return s, nil
}

// ReadSysStatsPinned reads aggregated sys stats from a pinned map directory.
func ReadSysStatsPinned(pinDir string) (SysStats, error) {
	sm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysStatsMap), nil)
	if err != nil {
		return SysStats{}, fmt.Errorf("open pinned sys_stats_map: %w", err)
	}
	defer sm.Close()
	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysCtrlMap), nil)
	if err != nil {
		return SysStats{}, fmt.Errorf("open pinned sys_ctrl_map: %w", err)
	}
	defer cm.Close()
	s, err := readSysStats(sm, cm)
	if err != nil {
		return s, err
	}
	return s, nil
}

// ReadSysProcsPinned lists tracked processes from a pinned map directory.
func ReadSysProcsPinned(pinDir string) ([]SysProcEntry, error) {
	pm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysProcMap), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned sys_proc_map: %w", err)
	}
	defer pm.Close()
	return listProcsMap(pm)
}

// HotSwapSysPinned atomically hot-swaps modelID on a live pinned sys tracer.
func HotSwapSysPinned(pinDir string, modelID uint8, model nn.V2Model) (uint32, error) {
	if int(modelID) >= SysMaxModels {
		return 0, fmt.Errorf("sys model_id %d out of range [0..%d]", modelID, SysMaxModels-1)
	}
	if err := model.Validate(); err != nil {
		return 0, err
	}
	mm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysModelMap), nil)
	if err != nil {
		return 0, fmt.Errorf("open pinned sys_model_map: %w", err)
	}
	defer mm.Close()
	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysCtrlMap), nil)
	if err != nil {
		return 0, fmt.Errorf("open pinned sys_ctrl_map: %w", err)
	}
	defer cm.Close()

	mid := uint32(modelID)
	var ctrl sysv2SysCtrl
	if err := cm.Lookup(&mid, &ctrl); err != nil {
		return 0, fmt.Errorf("lookup sys_ctrl_map[%d]: %w", modelID, err)
	}
	nextSlot := (ctrl.ActiveSlot & 1) ^ 1
	mapIdx := mid*2 + nextSlot
	bm := sysModelToBPF(model)
	if err := mm.Update(&mapIdx, &bm, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("write sys_model_map[%d]: %w", mapIdx, err)
	}
	ctrl.ActiveSlot = nextSlot
	if err := cm.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("flip sys_ctrl_map[%d]: %w", modelID, err)
	}
	return nextSlot, nil
}

// ReadSysCtrlPinned reads sys_ctrl_map[modelID] from a pinned map directory.
func ReadSysCtrlPinned(pinDir string, modelID uint8) (SysCtrl, error) {
	if int(modelID) >= SysMaxModels {
		return SysCtrl{}, fmt.Errorf("sys model_id %d out of range [0..%d]", modelID, SysMaxModels-1)
	}
	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysCtrlMap), nil)
	if err != nil {
		return SysCtrl{}, fmt.Errorf("open pinned sys_ctrl_map: %w", err)
	}
	defer cm.Close()
	mid := uint32(modelID)
	var bc sysv2SysCtrl
	if err := cm.Lookup(&mid, &bc); err != nil {
		return SysCtrl{}, fmt.Errorf("lookup sys_ctrl_map[%d]: %w", modelID, err)
	}
	return sysCtrlFromBPF(bc), nil
}

// SetSysCtrlPinned updates sys_ctrl_map[modelID] in a pinned map directory.
func SetSysCtrlPinned(pinDir string, modelID uint8, ctrl SysCtrl) error {
	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysCtrlMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_ctrl_map: %w", err)
	}
	defer cm.Close()
	return updateSysCtrlMap(cm, modelID, ctrl)
}

// WatchSysEvents streams decoded sys_event records from the pinned ring buffer.
func WatchSysEvents(ctx context.Context, pinDir string, handler func(SysEvent) bool) error {
	rbMap, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysEventsRb), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_events_rb: %w", err)
	}
	defer rbMap.Close()
	return watchSysRingbufMap(ctx, rbMap, func(raw []byte) bool {
		ev, err := DecodeSysEvent(raw)
		if err != nil {
			return true
		}
		return handler(ev)
	})
}

func AddSysAllowPIDPinned(pinDir string, pid uint32) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowPidMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_pid_map: %w", err)
	}
	defer m.Close()
	k, v := pid, uint8(1)
	if err := m.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("add allow pid %d: %w", pid, err)
	}
	return nil
}

func DelSysAllowPIDPinned(pinDir string, pid uint32) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowPidMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_pid_map: %w", err)
	}
	defer m.Close()
	k := pid
	if err := m.Delete(&k); err != nil {
		return fmt.Errorf("delete allow pid %d: %w", pid, err)
	}
	return nil
}

func AddSysAllowCgroupPinned(pinDir string, cgid uint64) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowCgroupMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_cgroup_map: %w", err)
	}
	defer m.Close()
	k, v := cgid, uint8(1)
	if err := m.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("add allow cgroup %d: %w", cgid, err)
	}
	return nil
}

func DelSysAllowCgroupPinned(pinDir string, cgid uint64) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowCgroupMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_cgroup_map: %w", err)
	}
	defer m.Close()
	k := cgid
	if err := m.Delete(&k); err != nil {
		return fmt.Errorf("delete allow cgroup %d: %w", cgid, err)
	}
	return nil
}

func AddSysAllowCommPinned(pinDir string, comm string) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowCommMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_comm_map: %w", err)
	}
	defer m.Close()
	return addAllowCommMap(m, comm)
}

func DelSysAllowCommPinned(pinDir string, comm string) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowCommMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_comm_map: %w", err)
	}
	defer m.Close()
	return delAllowCommMap(m, comm)
}

func AddSysAllowInodePinned(pinDir string, key SysInodeKey) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowInodeMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_inode_map: %w", err)
	}
	defer m.Close()
	return addAllowInodeMap(m, key)
}

func DelSysAllowInodePinned(pinDir string, key SysInodeKey) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowInodeMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_allow_inode_map: %w", err)
	}
	defer m.Close()
	return delAllowInodeMap(m, key)
}

// ListSysAllowlistPinned reads the allowlists from a pinned map directory.
func ListSysAllowlistPinned(pinDir string) (SysAllowlistSnapshot, error) {
	pm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowPidMap), nil)
	if err != nil {
		return SysAllowlistSnapshot{}, fmt.Errorf("open pinned sys_allow_pid_map: %w", err)
	}
	defer pm.Close()
	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowCgroupMap), nil)
	if err != nil {
		return SysAllowlistSnapshot{}, fmt.Errorf("open pinned sys_allow_cgroup_map: %w", err)
	}
	defer cm.Close()
	mm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowCommMap), nil)
	if err != nil {
		return SysAllowlistSnapshot{}, fmt.Errorf("open pinned sys_allow_comm_map: %w", err)
	}
	defer mm.Close()
	im, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysAllowInodeMap), nil)
	if err != nil {
		return SysAllowlistSnapshot{}, fmt.Errorf("open pinned sys_allow_inode_map: %w", err)
	}
	defer im.Close()
	return listAllowlistMaps(pm, cm, mm, im)
}

// QuarantineXDPPeerFromSysPinned marks peerIP as DROP in a pinned XDP
// v2_flow_map in xdpPinDir, translating a sys anomaly into an XDP peer quarantine.
// Loopback, unspecified, multicast and nil addresses are refused.
func QuarantineXDPPeerFromSysPinned(xdpPinDir string, peerIP net.IP, pred uint8, conf uint8) error {
	if len(peerIP) == 0 {
		return fmt.Errorf("quarantine peer: nil IP")
	}
	var key xdpv2V2FlowKey
	if ip4 := peerIP.To4(); ip4 != nil {
		if ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsMulticast() {
			return fmt.Errorf("quarantine peer: refusing non-routable IPv4 %s", ip4)
		}
		key.Family = 2 // AF_INET
		copy(key.Addr[:4], ip4)
	} else if ip16 := peerIP.To16(); ip16 != nil {
		if ip16.IsLoopback() || ip16.IsUnspecified() || ip16.IsMulticast() {
			return fmt.Errorf("quarantine peer: refusing non-routable IPv6 %s", ip16)
		}
		key.Family = 10 // AF_INET6
		copy(key.Addr[:], ip16)
	} else {
		return fmt.Errorf("quarantine peer: invalid IP %v", peerIP)
	}

	fm, err := ebpf.LoadPinnedMap(filepath.Join(xdpPinDir, xdpv2MapV2FlowMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned XDP v2_flow_map in %q: %w (is an XDP node pinned there?)", xdpPinDir, err)
	}
	defer fm.Close()

	var state xdpv2V2FlowState
	if err := fm.Lookup(&key, &state); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("lookup v2_flow_map: %w", err)
	}
	state.Verdict = 1 // V2_VERDICT_DROP
	state.LastPred = pred
	state.LastConf = conf
	if err := fm.Update(&key, &state, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update v2_flow_map: %w", err)
	}
	return nil
}

// xdpTightenConfThreshold returns the next XDP conf_threshold after a sys
// anomaly escalation: it raises cur by bump up to the 220 cap, and never
// lowers a threshold already at or above the cap (monotonic tightening).
func xdpTightenConfThreshold(cur, bump uint8) uint8 {
	const maxTightenConf = 220
	if cur >= maxTightenConf || bump == 0 {
		return cur
	}
	next := int(cur) + int(bump)
	if next > maxTightenConf {
		next = maxTightenConf
	}
	return uint8(next)
}

// TightenXDPFromSysPinned raises conf_threshold up to the 220 cap on a pinned
// XDP v2_ctrl_map in xdpPinDir, translating a sys anomaly escalation into an
// XDP enforcement tightening without ever lowering a higher configured
// threshold. Returns an actionable error when XDP is not pinned.
func TightenXDPFromSysPinned(xdpPinDir string, bump uint8) error {
	cm, err := ebpf.LoadPinnedMap(filepath.Join(xdpPinDir, xdpv2MapV2CtrlMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned XDP v2_ctrl_map in %q: %w (is an XDP node pinned there?)", xdpPinDir, err)
	}
	defer cm.Close()
	for mid := uint32(0); mid < wire.V2MaxModels; mid++ {
		var ctrl xdpv2V2ModelCtrl
		if err := cm.Lookup(&mid, &ctrl); err != nil {
			return fmt.Errorf("lookup v2_ctrl_map[%d]: %w", mid, err)
		}
		if mid != 0 && ctrl.AuthK0 == 0 && ctrl.AuthK1 == 0 {
			continue
		}
		next := xdpTightenConfThreshold(ctrl.ConfThreshold, bump)
		if next == ctrl.ConfThreshold {
			continue
		}
		ctrl.ConfThreshold = next
		if err := cm.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update v2_ctrl_map[%d]: %w", mid, err)
		}
	}
	return nil
}

// AddSuspectPeerPinned inserts or refreshes a suspect peer in the pinned
// sys_suspect_peer_map. ttl <= 0 stores a non-expiring entry.
func AddSuspectPeerPinned(sysPinDir string, ip netip.Addr, score uint32, ttl time.Duration) error {
	pk, err := NormalizePeerKey(ip)
	if err != nil {
		return fmt.Errorf("add suspect peer: %w", err)
	}
	var expires uint64
	if ttl > 0 {
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
			return fmt.Errorf("add suspect peer: clock_gettime: %w", err)
		}
		expires = uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec) + uint64(ttl.Nanoseconds())
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(sysPinDir, sysv2MapSysSuspectPeerMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_suspect_peer_map: %w", err)
	}
	defer m.Close()
	k := sysv2SysPeerKey{Addr: pk.Addr}
	v := sysv2SysSuspectPeer{ExpiresNs: expires, Score: score}
	if err := m.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update sys_suspect_peer_map for %s: %w", ip, err)
	}
	return nil
}

// RemoveSuspectPeerPinned deletes a peer from the pinned sys_suspect_peer_map.
func RemoveSuspectPeerPinned(sysPinDir string, ip netip.Addr) error {
	pk, err := NormalizePeerKey(ip)
	if err != nil {
		return fmt.Errorf("remove suspect peer: %w", err)
	}
	m, err := ebpf.LoadPinnedMap(filepath.Join(sysPinDir, sysv2MapSysSuspectPeerMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_suspect_peer_map: %w", err)
	}
	defer m.Close()
	k := sysv2SysPeerKey{Addr: pk.Addr}
	if err := m.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("delete sys_suspect_peer_map for %s: %w", ip, err)
	}
	return nil
}

// ListSuspectPeersPinned enumerates all entries in the pinned
// sys_suspect_peer_map.
func ListSuspectPeersPinned(sysPinDir string) ([]SysSuspectPeerEntry, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(sysPinDir, sysv2MapSysSuspectPeerMap), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned sys_suspect_peer_map: %w", err)
	}
	defer m.Close()
	var out []SysSuspectPeerEntry
	var key sysv2SysPeerKey
	var val sysv2SysSuspectPeer
	it := m.Iterate()
	for it.Next(&key, &val) {
		addr := netip.AddrFrom16(key.Addr).Unmap()
		out = append(out, SysSuspectPeerEntry{
			IP:        addr.String(),
			Score:     val.Score,
			Hits:      val.Hits,
			ExpiresNS: val.ExpiresNs,
		})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate sys_suspect_peer_map: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}

func cgroupPolicyToBPF(pol SysCgroupPolicy) sysv2SysCgroupPolicy {
	return sysv2SysCgroupPolicy{
		PolicyMask:    pol.PolicyMask,
		EnforceMode:   pol.EnforceMode,
		ModelId:       pol.ModelID,
		ConfThreshold: pol.ConfThreshold,
		// Every policy written to sys_cg_policy_map must be marked active; the
		// kernel only applies entries with SYS_CG_POLICY_FLAG_ACTIVE set.
		Flags: pol.Flags | SysCGPolicyFlagActive,
	}
}

func cgroupPolicyFromBPF(b sysv2SysCgroupPolicy) SysCgroupPolicy {
	return SysCgroupPolicy{
		PolicyMask:    b.PolicyMask,
		EnforceMode:   b.EnforceMode,
		ModelID:       b.ModelId,
		ConfThreshold: b.ConfThreshold,
		Flags:         b.Flags,
	}
}

// SetCgroupPolicyPinned inserts or replaces a per-cgroup policy entry in the
// pinned sys_cg_policy_map.
func SetCgroupPolicyPinned(pinDir string, cgroupID uint64, pol SysCgroupPolicy) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysCgPolicyMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_cg_policy_map: %w", err)
	}
	defer m.Close()
	k := cgroupID
	v := cgroupPolicyToBPF(pol)
	if err := m.Update(&k, &v, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update sys_cg_policy_map for cgroup %d: %w", cgroupID, err)
	}
	return nil
}

// RemoveCgroupPolicyPinned deletes a cgroup from the pinned sys_cg_policy_map.
func RemoveCgroupPolicyPinned(pinDir string, cgroupID uint64) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysCgPolicyMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_cg_policy_map: %w", err)
	}
	defer m.Close()
	k := cgroupID
	if err := m.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("delete sys_cg_policy_map for cgroup %d: %w", cgroupID, err)
	}
	return nil
}

// ListCgroupPoliciesPinned enumerates all entries in the pinned
// sys_cg_policy_map, sorted by cgroup ID.
func ListCgroupPoliciesPinned(pinDir string) ([]SysCgroupPolicyEntry, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysCgPolicyMap), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned sys_cg_policy_map: %w", err)
	}
	defer m.Close()
	var out []SysCgroupPolicyEntry
	var key uint64
	var val sysv2SysCgroupPolicy
	it := m.Iterate()
	for it.Next(&key, &val) {
		out = append(out, SysCgroupPolicyEntry{
			CgroupID: key,
			Policy:   cgroupPolicyFromBPF(val),
		})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate sys_cg_policy_map: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CgroupID < out[j].CgroupID })
	return out, nil
}

// LoadSysModelSlotPinned writes model m into both slot entries of sys_model_map
// for modelID (0..SysMaxModels-1), matching the active/inactive slot lookup in
// bpf/sys_v2.c so per-cgroup routing to modelID works immediately.
func LoadSysModelSlotPinned(pinDir string, modelID uint8, m nn.V2Model) error {
	if int(modelID) >= SysMaxModels {
		return fmt.Errorf("sys model_id %d out of range [0..%d]", modelID, SysMaxModels-1)
	}
	if err := m.Validate(); err != nil {
		return err
	}
	mm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, sysv2MapSysModelMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned sys_model_map: %w", err)
	}
	defer mm.Close()
	mid := uint32(modelID)
	bm := sysModelToBPF(m)
	for slot := uint32(0); slot < 2; slot++ {
		idx := mid*2 + slot
		if err := mm.Update(&idx, &bm, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write sys_model_map[%d]: %w", idx, err)
		}
	}
	return nil
}

func xdpFlowKeyFromAddr(ip netip.Addr) (xdpv2V2FlowKey, error) {
	var key xdpv2V2FlowKey
	if !ip.IsValid() {
		return key, fmt.Errorf("invalid peer IP")
	}
	ip = ip.Unmap()
	if ip.Is4() {
		key.Family = 2 // AF_INET
		a := ip.As4()
		copy(key.Addr[:4], a[:])
		return key, nil
	}
	if ip.Is6() {
		key.Family = 10 // AF_INET6
		a := ip.As16()
		copy(key.Addr[:], a[:])
		return key, nil
	}
	return key, fmt.Errorf("invalid peer IP %v", ip)
}

// UnquarantineXDPPeerPinned clears the DROP verdict for ip in a pinned XDP
// v2_flow_map, leaving flow accounting intact.
func UnquarantineXDPPeerPinned(xdpPinDir string, ip netip.Addr) error {
	key, err := xdpFlowKeyFromAddr(ip)
	if err != nil {
		return fmt.Errorf("unquarantine peer: %w", err)
	}
	fm, err := ebpf.LoadPinnedMap(filepath.Join(xdpPinDir, xdpv2MapV2FlowMap), nil)
	if err != nil {
		return fmt.Errorf("open pinned XDP v2_flow_map in %q: %w (is an XDP node pinned there?)", xdpPinDir, err)
	}
	defer fm.Close()
	var state xdpv2V2FlowState
	if err := fm.Lookup(&key, &state); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return fmt.Errorf("lookup v2_flow_map: %w", err)
	}
	if state.Verdict != V2VerdictDrop {
		return nil
	}
	state.Verdict = 0
	state.VerdictTsNs = 0
	state.PortChanges = 0
	state.UniquePortXor = 0
	state.TcpCount = 0
	state.UdpCount = 0
	state.IcmpCount = 0
	state.SynCount = 0
	state.RstCount = 0
	state.FinCount = 0
	state.PshCount = 0
	state.SmallPktCount = 0
	state.WindowPkts = 0
	if err := fm.Update(&key, &state, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update v2_flow_map: %w", err)
	}
	return nil
}

// ListQuarantinedXDPPeersPinned returns all V2_VERDICT_DROP flows from a
// pinned XDP v2_flow_map.
func ListQuarantinedXDPPeersPinned(xdpPinDir string) ([]XDPQuarantineEntry, error) {
	fm, err := ebpf.LoadPinnedMap(filepath.Join(xdpPinDir, xdpv2MapV2FlowMap), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned XDP v2_flow_map in %q: %w (is an XDP node pinned there?)", xdpPinDir, err)
	}
	defer fm.Close()
	var out []XDPQuarantineEntry
	var key xdpv2V2FlowKey
	var val xdpv2V2FlowState
	it := fm.Iterate()
	for it.Next(&key, &val) {
		if val.Verdict != V2VerdictDrop {
			continue
		}
		var peerIP string
		if key.Family == 10 {
			peerIP = net.IP(append([]byte(nil), key.Addr[:]...)).String()
		} else {
			peerIP = net.IPv4(key.Addr[0], key.Addr[1], key.Addr[2], key.Addr[3]).String()
		}
		out = append(out, XDPQuarantineEntry{
			PeerIP:   peerIP,
			Family:   key.Family,
			Verdict:  val.Verdict,
			LastPred: val.LastPred,
			LastConf: val.LastConf,
			Packets:  val.PktCount,
			Bytes:    val.ByteCount,
		})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate v2_flow_map: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerIP < out[j].PeerIP })
	return out, nil
}

// VerifySysAll audits CO-RE BTF sections and kernel verifier proof stats for
// all sysv2 programs.
func VerifySysAll() (VerifyReport, error) {
	ef, err := elf.NewFile(bytes.NewReader(_Sysv2Bytes))
	if err != nil {
		return VerifyReport{}, fmt.Errorf("parse sysv2 ELF: %w", err)
	}
	defer ef.Close()

	var rep VerifyReport
	if sec := ef.Section(".BTF"); sec != nil {
		rep.HasBTF = true
		rep.BTFBytes = sec.Size
	}
	if sec := ef.Section(".BTF.ext"); sec != nil {
		rep.HasBTFExt = true
		rep.BTFExtBytes = sec.Size
	}
	if !rep.HasBTF || !rep.HasBTFExt {
		return rep, fmt.Errorf("sysv2 missing CO-RE BTF metadata: .BTF=%v .BTF.ext=%v", rep.HasBTF, rep.HasBTFExt)
	}

	spec, err := loadSysv2()
	if err != nil {
		return rep, err
	}

	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	sort.Strings(names)

	var coll *ebpf.Collection
	if hasBPFVerifyCap() {
		if err := rlimit.RemoveMemlock(); err != nil {
			return rep, err
		}
		coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel: ebpf.LogLevelStats,
			},
		})
		if err != nil && !HasBPFLSM() && (errors.Is(err, ebpf.ErrNotSupported) || strings.Contains(err.Error(), "LSM hook not supported")) {
			// Kernels compiled without CONFIG_BPF_LSM (e.g. Alpine -virt) cannot
			// load optional Tier-2 lsm/* programs; verify all 15 Tier-1 programs.
			tier1Spec, serr := loadSysv2()
			if serr != nil {
				return rep, serr
			}
			for _, lsmName := range sysLSMPrograms {
				delete(tier1Spec.Programs, lsmName)
			}
			coll, err = ebpf.NewCollectionWithOptions(tier1Spec, ebpf.CollectionOptions{
				Programs: ebpf.ProgramOptions{
					LogLevel: ebpf.LogLevelStats,
				},
			})
		}
		if err != nil {
			return rep, fmt.Errorf("kernel verifier rejected sysv2: %+v", err)
		}
		defer coll.Close()
	}

	for _, name := range names {
		ps := spec.Programs[name]
		pr := ProgVerifyReport{
			Name:          name,
			BytecodeInsns: len(ps.Instructions),
			FloatOps:      0,
		}
		if coll != nil {
			if prog := coll.Programs[name]; prog != nil {
				log := prog.VerifierLog
				pr.VerifiedInKernel = true
				pr.ProcessedInsns = parseMatchInt(reProcessed, log)
				pr.StackDepthBytes = parseMatchInt(reStack, log)
				pr.MaxStatesPerInsn = parseMatchInt(reMaxStates, log)
				pr.TotalStates = parseMatchInt(reTotalState, log)
				pr.PeakStates = parseMatchInt(rePeakState, log)
				for _, line := range splitLines(log) {
					if reProcessed.MatchString(line) {
						pr.VerifierStatsLine = line
						break
					}
				}
				if pr.StackDepthBytes > 512 {
					return rep, fmt.Errorf("sys program %s stack %d > 512", name, pr.StackDepthBytes)
				}
				if pr.ProcessedInsns <= 0 || pr.ProcessedInsns >= 1_000_000 {
					return rep, fmt.Errorf("sys program %s processed insns out of bounds: %d", name, pr.ProcessedInsns)
				}
			} else if strings.HasPrefix(name, "sys_lsm_") {
				pr.VerifierStatsLine = "kernel lacks CONFIG_BPF_LSM"
			}
		}
		rep.Programs = append(rep.Programs, pr)
	}
	return rep, nil
}
