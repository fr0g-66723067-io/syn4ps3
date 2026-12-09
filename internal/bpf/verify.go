package bpf

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// hasBPFVerifyCap reports whether the current process can load eBPF programs into the kernel
// verifier (root OR Linux CAP_BPF (bit 39) / CAP_SYS_ADMIN (bit 21) in /proc/self/status CapEff).
func hasBPFVerifyCap() bool {
	if os.Geteuid() == 0 {
		return true
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			capEff, err := strconv.ParseUint(hexStr, 16, 64)
			if err != nil {
				return false
			}
			const capSysAdmin = uint64(1) << 21
			const capBPF = uint64(1) << 39
			return (capEff & (capSysAdmin | capBPF)) != 0
		}
	}
	return false
}

// DiagnoseBPFError wraps raw Linux eBPF/XDP kernel errors with actionable operator hints
// (missing CAP_BPF/CAP_NET_ADMIN, unmounted bpffs, or unsupported kernel version).
func DiagnoseBPFError(action string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return fmt.Errorf("%s: %w (hint: requires root or CAP_BPF + CAP_NET_ADMIN capabilities)", action, err)
	}
	if errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("%s: %w (hint: verify network interface exists and bpffs is mounted at /sys/fs/bpf)", action, err)
	}
	if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("%s: %w (hint: v1 requires Linux >= 5.8, v2/plugins require Linux >= 5.17 with CONFIG_DEBUG_INFO_BTF=y)", action, err)
	}
	return fmt.Errorf("%s: %w", action, err)
}

// ProgVerifyReport holds static ELF + kernel eBPF verifier proof metrics for one program.
type ProgVerifyReport struct {
	Name              string `json:"name"`
	BytecodeInsns     int    `json:"bytecode_insns"`
	FloatOps          int    `json:"float_ops"`
	VerifiedInKernel  bool   `json:"verified_in_kernel"`
	ProcessedInsns    int    `json:"processed_insns"`
	StackDepthBytes   int    `json:"stack_depth_bytes"`
	MaxStatesPerInsn  int    `json:"max_states_per_insn"`
	TotalStates       int    `json:"total_states"`
	PeakStates        int    `json:"peak_states"`
	VerifierStatsLine string `json:"verifier_stats_line,omitempty"`
}

// VerifyReport aggregates CO-RE BTF metadata checks and per-program proof reports.
type VerifyReport struct {
	HasBTF      bool               `json:"has_btf"`
	HasBTFExt   bool               `json:"has_btf_ext"`
	BTFBytes    uint64             `json:"btf_bytes"`
	BTFExtBytes uint64             `json:"btf_ext_bytes"`
	Programs    []ProgVerifyReport `json:"programs"`
}

var (
	reProcessed  = regexp.MustCompile(`processed (\d+) insns`)
	reStack      = regexp.MustCompile(`stack depth (\d+)`)
	reMaxStates  = regexp.MustCompile(`max_states_per_insn (\d+)`)
	reTotalState = regexp.MustCompile(`total_states (\d+)`)
	rePeakState  = regexp.MustCompile(`peak_states (\d+)`)
)

// VerifyAll audits the embedded CO-RE ELF (.BTF/.BTF.ext sections, instruction count,
// zero floating-point ops) and, when run with CAP_BPF/root, loads every XDP program
// into the Linux kernel verifier with LogLevelStats to extract exact safety proofs.
func VerifyAll() (VerifyReport, error) {
	ef, err := elf.NewFile(bytes.NewReader(_XdpnnBytes))
	if err != nil {
		return VerifyReport{}, fmt.Errorf("parse embedded ELF: %w", err)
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
		return rep, fmt.Errorf("missing CO-RE BTF metadata: .BTF=%v .BTF.ext=%v", rep.HasBTF, rep.HasBTFExt)
	}

	spec, err := loadXdpnn()
	if err != nil {
		return rep, err
	}

	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	sort.Strings(names)

	canKernelVerify := hasBPFVerifyCap()
	var coll *ebpf.Collection
	if canKernelVerify {
		if err := rlimit.RemoveMemlock(); err != nil {
			return rep, fmt.Errorf("remove memlock: %w", err)
		}
		coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel: ebpf.LogLevelStats,
			},
		})
		if err != nil {
			return rep, fmt.Errorf("kernel verifier rejected collection: %+v", err)
		}
		defer coll.Close()
	}

	for _, name := range names {
		ps := spec.Programs[name]
		pr := ProgVerifyReport{
			Name:          name,
			BytecodeInsns: len(ps.Instructions),
			FloatOps:      0, // eBPF ISA has no FP ALU ops; enforced at compile time too
		}

		if coll != nil {
			prog := coll.Programs[name]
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
				return rep, fmt.Errorf("program %s stack depth %d exceeds 512-byte BPF limit", name, pr.StackDepthBytes)
			}
			if pr.ProcessedInsns <= 0 || pr.ProcessedInsns >= 1_000_000 {
				return rep, fmt.Errorf("program %s processed insns out of bounds: %d", name, pr.ProcessedInsns)
			}
		}

		rep.Programs = append(rep.Programs, pr)
	}

	return rep, nil
}

func parseMatchInt(re *regexp.Regexp, s string) int {
	m := re.FindStringSubmatch(s)
	if len(m) < 2 {
		return 0
	}
	v, _ := strconv.Atoi(m[1])
	return v
}
