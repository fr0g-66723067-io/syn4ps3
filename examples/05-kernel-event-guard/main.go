// Example 05: Kernel/host-event ML guard — train (or load) the 8-class sys model,
// extract exact 64-D int8 feature vectors from realistic process states via
// SysStateToFeatures, run bit-exact quantized inference (V2Model.Forward), and
// verify benign vs malicious classification across all host event classes.
//
// Pure Go + stdlib: runs unprivileged on Linux, macOS, and Windows.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

// Hook IDs mirroring bpf/sys_core.h SYS_HOOK_* (not re-exported by pkg/syn4ps3).
const (
	hookFork        uint8 = 1
	hookExec        uint8 = 2
	hookSignal      uint8 = 4
	hookCommitCreds uint8 = 5
	hookMprotect    uint8 = 6
	hookMmap        uint8 = 7
	hookMemfd       uint8 = 8
	hookPtrace      uint8 = 9
	hookSetuid      uint8 = 10
	hookNs          uint8 = 11
	hookBpf         uint8 = 12
	hookKmod        uint8 = 13
	hookFileOpen    uint8 = 14
	hookSockConnect uint8 = 15
	hookExploitPrim uint8 = 16
)

// Per-process state flag bits mirroring bpf/sys_core.h SYS_PFLAG_* (bits 0..11).
const (
	flagMemfdExec      uint32 = 1 << 0
	flagTmpExec        uint32 = 1 << 1
	flagDeletedExec    uint32 = 1 << 2
	flagRwxSeen        uint32 = 1 << 3
	flagPtraceSeen     uint32 = 1 << 4
	flagKmodSeen       uint32 = 1 << 5
	flagBpfSeen        uint32 = 1 << 6
	flagCredDrift      uint32 = 1 << 7
	flagSensitiveOpen  uint32 = 1 << 8
	flagNsChange       uint32 = 1 << 9
	flagInContainer    uint32 = 1 << 10
	flagParentPrivJump uint32 = 1 << 11
)

// Output class indices matching SysClassNames.
const (
	classBenignSys      = 0
	classPrivEscalation = 1
	classMemCorruption  = 2
	classCodeInjection  = 3
	classFilelessExec   = 4
	classContainerEsc   = 5
	classKernelTamper   = 6
	classCredExfilShell = 7
)

type scenario struct {
	name   string
	label  int
	hook   uint8
	benign bool
	ps     syn4ps3.SysSampleState
}

func hist(types []uint8, iatBase int) ([16]int8, [16]int8) {
	var evTypes, evIats [16]int8
	for i := range 16 {
		if i < len(types) {
			evTypes[i] = int8(types[i])
			evIats[i] = int8(iatBase + i)
		}
	}
	return evTypes, evIats
}

func withHist(ps syn4ps3.SysSampleState, types []uint8, iatBase int) syn4ps3.SysSampleState {
	ps.RecentEvTypes, ps.RecentEvIats = hist(types, iatBase)
	return ps
}

// scenarios mirrors the calibrated host-process distribution emitted by
// bpf/sys_core.h sys_proc_to_features(): one profile per class (plus the
// benign shell/compiler/JIT variants that must never alert).
func scenarios() []scenario {
	mk := func(name string, label int, benign bool, hook uint8, ps syn4ps3.SysSampleState, h []uint8, iat int) scenario {
		return scenario{name: name, label: label, benign: benign, hook: hook, ps: withHist(ps, h, iat)}
	}

	return []scenario{
		mk("benign_shell", classBenignSys, true, hookExec, syn4ps3.SysSampleState{
			StartEuid: 1000, LastEuid: 1000, EwmaIATUs: 45, EwmaSeverity: 8,
			SyscallCatMask: 0x1, ExecCount: 2, ForkCount: 1,
			CapableCount: 1, SensitiveOpenCount: 1, SockConnectCount: 1, EventCount: 12,
		}, []uint8{hookExec, hookExec, hookExec}, 42),

		mk("benign_compiler", classBenignSys, true, hookFork, syn4ps3.SysSampleState{
			StartEuid: 1000, LastEuid: 1000, EwmaIATUs: 65, EwmaSeverity: 14,
			SyscallCatMask: 0x3, ExecCount: 35, ForkCount: 40,
			CapableCount: 3, SensitiveOpenCount: 1, EventCount: 85,
		}, []uint8{hookFork, hookExec, hookFork, hookExec}, 58),

		mk("benign_jit_runtime", classBenignSys, true, hookMprotect, syn4ps3.SysSampleState{
			StartEuid: 1000, LastEuid: 1000, EwmaIATUs: 52, EwmaSeverity: 16,
			Flags:             flagRwxSeen,
			MprotectExecCount: 1, SyscallCatMask: 0x7, ExecCount: 2, ForkCount: 1,
			CapableCount: 1, EventCount: 24,
		}, []uint8{hookMmap, hookMprotect, hookExec}, 47),

		mk("priv_escalation", classPrivEscalation, false, hookCommitCreds, syn4ps3.SysSampleState{
			StartCaps: 0x1, LastCaps: 0x000001FFFFFFFFFF, EventCount: 50,
			StartEuid: 1000, LastEuid: 0, EwmaIATUs: 14, EwmaSeverity: 110,
			Flags:          flagCredDrift | flagParentPrivJump,
			SyscallCatMask: 0xF, ExecCount: 4, ForkCount: 3, SetuidCount: 3,
			CapableCount: 8, SensitiveOpenCount: 2, PidNsLevel: 1,
		}, []uint8{hookCommitCreds, hookSetuid, hookExec, hookCommitCreds, hookSetuid}, 6),

		mk("mem_corruption", classMemCorruption, false, hookExploitPrim, syn4ps3.SysSampleState{
			EventCount: 80, StartEuid: 1000, LastEuid: 1000,
			EwmaIATUs: 8, EwmaSeverity: 125,
			Flags:          flagMemfdExec | flagTmpExec | flagDeletedExec | flagRwxSeen,
			SyscallCatMask: 0x33, ExecCount: 2, ForkCount: 1, NsCount: 1,
			SigsegvCount: 5, SigabortCount: 2, MprotectExecCount: 5, MmapRWXCount: 4,
			MemfdCount: 3, ExploitPrimCount: 2, SensitiveOpenCount: 2,
			SockConnectCount: 1, CrashRespawnCount: 2, RwxSeqCount: 2, PidNsLevel: 1,
		}, []uint8{hookMprotect, hookMmap, hookMemfd, hookExploitPrim, hookSignal}, 5),

		mk("fileless_memfd_exec", classFilelessExec, false, hookMemfd, syn4ps3.SysSampleState{
			StartEuid: 1000, LastEuid: 1000, EventCount: 40,
			EwmaIATUs: 20, EwmaSeverity: 72,
			Flags:          flagMemfdExec | flagTmpExec | flagDeletedExec,
			SyscallCatMask: 0x19, MemfdCount: 4, MmapRWXCount: 2, SockConnectCount: 3,
			ExecCount: 2, ForkCount: 1, SensitiveOpenCount: 1,
		}, []uint8{hookMemfd, hookMmap, hookExec, hookSockConnect}, 16),

		mk("ptrace_code_injection", classCodeInjection, false, hookPtrace, syn4ps3.SysSampleState{
			StartEuid: 1000, LastEuid: 1000, EventCount: 45,
			EwmaIATUs: 18, EwmaSeverity: 86,
			Flags:          flagPtraceSeen | flagRwxSeen,
			SyscallCatMask: 0x27, PtraceCount: 4, RwxSeqCount: 5,
			MprotectExecCount: 3, MmapRWXCount: 2, ExecCount: 2, ForkCount: 1,
			CapableCount: 1, SensitiveOpenCount: 1,
		}, []uint8{hookPtrace, hookMprotect, hookMmap, hookPtrace}, 12),

		mk("container_escape", classContainerEsc, false, hookNs, syn4ps3.SysSampleState{
			StartCaps: 0x1, LastCaps: 0x7F8, StartEuid: 0, LastEuid: 0,
			EventCount: 45, EwmaIATUs: 35, EwmaSeverity: 76,
			Flags:          flagInContainer | flagNsChange,
			SyscallCatMask: 0x1B, PidNsLevel: 2, NsCount: 4, CapableCount: 7,
			SetuidCount: 1, SensitiveOpenCount: 4, ExecCount: 2, ForkCount: 1,
		}, []uint8{hookNs, hookSetuid, hookNs, hookSetuid, hookFileOpen}, 14),

		mk("kernel_tamper", classKernelTamper, false, hookBpf, syn4ps3.SysSampleState{
			StartCaps: 0x1, LastCaps: 0x1, StartEuid: 0, LastEuid: 0,
			EventCount: 35, EwmaIATUs: 30, EwmaSeverity: 92,
			Flags:          flagBpfSeen | flagKmodSeen,
			SyscallCatMask: 0x2D, BpfKmodCount: 5, SensitiveOpenCount: 4,
			CapableCount: 3, ExecCount: 2, ForkCount: 1,
		}, []uint8{hookFileOpen, hookBpf, hookKmod, hookFileOpen}, 20),

		mk("cred_exfil_reverse_shell", classCredExfilShell, false, hookSockConnect, syn4ps3.SysSampleState{
			StartEuid: 1000, LastEuid: 1000, EventCount: 45,
			EwmaIATUs: 35, EwmaSeverity: 72,
			Flags:          flagSensitiveOpen,
			SyscallCatMask: 0x15, SensitiveOpenCount: 6, SockConnectCount: 5,
			ExecCount: 4, ForkCount: 2, CapableCount: 1,
		}, []uint8{hookFileOpen, hookSockConnect, hookExec, hookSockConnect}, 22),
	}
}

func main() {
	weightsPath := flag.String("weights", "", "load quantized v2 sys model JSON instead of training")
	saveWeights := flag.String("save-weights", "", "optional path to write the trained/loaded model JSON")
	outCSV := flag.String("out-csv", "", "optional path to export labeled 64-D sys features as CSV")
	epochs := flag.Int("epochs", 160, "QAT training epochs when training from scratch")
	seed := flag.Int64("seed", 2026, "training seed")
	flag.Parse()

	luts := syn4ps3.DefaultV2LUTs()

	var model syn4ps3.V2Model
	if *weightsPath != "" {
		m, err := syn4ps3.LoadV2Model(*weightsPath)
		if err != nil {
			log.Fatalf("LoadV2Model(%s): %v", *weightsPath, err)
		}
		model = m
		fmt.Printf("[ex05] loaded sys model weights from %s\n", *weightsPath)
	} else {
		m, rep, err := syn4ps3.TrainV2SysModel(*seed, *epochs)
		if err != nil {
			log.Fatalf("TrainV2SysModel: %v", err)
		}
		model = m
		fmt.Printf("[ex05] trained 8-class sys model seed=%d epochs=%d train=%d test=%d float_acc=%.2f%% quant_acc=%.2f%%\n",
			*seed, *epochs, rep.TrainSamples, rep.TestSamples, rep.FloatAccuracy*100, rep.QuantAccuracy*100)
	}
	if *saveWeights != "" {
		if err := model.SaveJSON(*saveWeights); err != nil {
			log.Fatalf("SaveJSON(%s): %v", *saveWeights, err)
		}
		fmt.Printf("[ex05] saved model weights to %s\n", *saveWeights)
	}

	scens := scenarios()
	var dataset []syn4ps3.V2Sample
	failures := 0

	fmt.Printf("[ex05] %-28s %-20s %-20s %-8s %s\n", "scenario", "expected", "predicted", "conf", "status")
	for _, sc := range scens {
		features := syn4ps3.SysStateToFeatures(sc.ps, sc.hook)
		dataset = append(dataset, syn4ps3.V2Sample{Features: features, Label: sc.label})

		_, pred, conf := model.Forward(features, luts)
		predicted := "?"
		if int(pred) < len(syn4ps3.SysClassNames) {
			predicted = syn4ps3.SysClassNames[pred]
		}
		confPct := float64(conf) / 255.0 * 100.0

		status := "ok"
		if sc.benign {
			// Benign profiles must never be classified as malicious.
			if int(pred) != classBenignSys {
				status = "MISCLASSIFIED(benign->malicious)"
				failures++
			}
		} else if int(pred) == classBenignSys {
			// Canonical anomaly profiles must never be classified as benign.
			status = "MISCLASSIFIED(malicious->benign)"
			failures++
		}
		fmt.Printf("[ex05] %-28s %-20s %-20s %5.1f%%  %s\n",
			sc.name, syn4ps3.SysClassNames[sc.label], predicted, confPct, status)
	}

	if *outCSV != "" {
		if err := syn4ps3.WriteSysSamplesCSV(*outCSV, dataset); err != nil {
			log.Fatalf("WriteSysSamplesCSV(%s): %v", *outCSV, err)
		}
		fmt.Printf("[ex05] exported %d labeled samples (64-D int8 features) to %s\n", len(dataset), *outCSV)
	}

	if failures > 0 {
		fmt.Fprintf(os.Stderr, "[ex05] FAIL: %d scenario(s) misclassified\n", failures)
		os.Exit(1)
	}
	fmt.Printf("[ex05] PASS: %d/%d scenarios classified within safety contract\n", len(scens), len(scens))
}
