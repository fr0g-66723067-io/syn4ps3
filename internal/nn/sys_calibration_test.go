package nn

import (
	"bytes"
	"os"
	"testing"
)

const (
	sysCalibModelPath    = "../../testdata/v2_sys_model.json"
	sysCalibBaselinePath = "../../testdata/v2_sys_benign_baseline.csv"
)

// TestSysModelRealBenignFalsePositiveGate pins the committed sys model against
// all 600 sanitized real Linux 7.0 benign workstation vectors. Raw FP rate must
// stay <= 0.5% and no benign vector may trigger a high-confidence alert
// (pred != 0 && conf >= 220), which matches the kernel default threshold.
func TestSysModelRealBenignFalsePositiveGate(t *testing.T) {
	m, err := LoadV2JSON(sysCalibModelPath)
	if err != nil {
		t.Fatalf("load sys model: %v", err)
	}
	samples, sc, err := LoadV2Dataset(sysCalibBaselinePath, DatasetOptions{Format: DatasetFormatCSV, Scale: ScaleNone})
	if err != nil {
		t.Fatalf("load real benign baseline: %v", err)
	}
	if sc.Mode != ScaleNone {
		t.Fatalf("baseline scaler mode=%s, want %s", sc.Mode, ScaleNone)
	}
	if len(samples) != 600 {
		t.Fatalf("baseline sample count=%d, want 600", len(samples))
	}
	luts := DefaultV2LUTs()
	rawFP, highFP := 0, 0
	var fpClasses [V2OutDim]int
	for i := range samples {
		s := samples[i]
		if s.Label != 0 {
			t.Fatalf("baseline sample[%d] label=%d, want 0", i, s.Label)
		}
		_, pred, conf := m.Forward(s.Features, luts)
		if pred != 0 {
			rawFP++
			fpClasses[pred]++
			if conf >= 220 {
				highFP++
				if highFP <= 5 {
					t.Errorf("sample[%d] high-confidence false positive: pred=%d (%s) conf=%d",
						i, pred, SysClassNames[pred], conf)
				}
			}
		}
	}
	rawRate := float64(rawFP) / float64(len(samples))
	if rawRate > 0.005 {
		t.Errorf("real benign raw FP rate=%.3f%% (%d/%d, classes=%v), want <= 0.5%%",
			100*rawRate, rawFP, len(samples), fpClasses)
	}
	if highFP != 0 {
		t.Errorf("real benign high-confidence FP (conf>=220)=%d, want 0", highFP)
	}
	t.Logf("real benign gate: rawFP=%d/%d (%.3f%%) highConfFP=%d",
		rawFP, len(samples), 100*rawRate, highFP)
}

// TestSysModelAnomalyRecallGate evaluates the committed sys model on a fresh,
// unseen synthetic 8-class validation set (seed 9091) and pins per-anomaly-class
// recall >= 95% plus overall 8-class accuracy >= 97%.
func TestSysModelAnomalyRecallGate(t *testing.T) {
	m, err := LoadV2JSON(sysCalibModelPath)
	if err != nil {
		t.Fatalf("load sys model: %v", err)
	}
	samples := GenerateSysCalibratedDataset(9091, 80)
	if len(samples) != 80*V2OutDim {
		t.Fatalf("validation sample count=%d, want %d", len(samples), 80*V2OutDim)
	}
	luts := DefaultV2LUTs()
	var clsCorrect, clsTotal [V2OutDim]int
	correct := 0
	for i := range samples {
		s := samples[i]
		_, pred, _ := m.Forward(s.Features, luts)
		clsTotal[s.Label]++
		if int(pred) == s.Label {
			correct++
			clsCorrect[s.Label]++
		}
	}
	overall := float64(correct) / float64(len(samples))
	if overall < 0.97 {
		t.Errorf("overall 8-class accuracy=%.2f%% (%d/%d), want >= 97%%",
			100*overall, correct, len(samples))
	}
	for cls := 1; cls < V2OutDim; cls++ {
		recall := float64(clsCorrect[cls]) / float64(clsTotal[cls])
		t.Logf("class %d %-18s recall=%d/%d (%.2f%%)",
			cls, SysClassNames[cls], clsCorrect[cls], clsTotal[cls], 100*recall)
		if recall < 0.95 {
			t.Errorf("class %d (%s) recall=%.2f%% (%d/%d), want >= 95%%",
				cls, SysClassNames[cls], 100*recall, clsCorrect[cls], clsTotal[cls])
		}
	}
	t.Logf("overall 8-class accuracy=%.2f%% (%d/%d)", 100*overall, correct, len(samples))
}

const sysCalibRealCorpusPath = "../../testdata/v2_sys_real_corpus.csv"

// evalSysConfusion runs exact quantized inference and returns an 8x8 confusion
// matrix (rows=true label, cols=predicted) plus per-class precision/recall.
func evalSysConfusion(t *testing.T, tag string, m V2Model, samples []V2Sample) (cm [V2OutDim][V2OutDim]int, recall, precision [V2OutDim]float64) {
	t.Helper()
	luts := DefaultV2LUTs()
	var total [V2OutDim]int
	var predTotal [V2OutDim]int
	for i := range samples {
		s := samples[i]
		_, pred, _ := m.Forward(s.Features, luts)
		cm[s.Label][pred]++
		total[s.Label]++
		predTotal[pred]++
	}
	t.Logf("=== %s confusion matrix (rows=true, cols=pred) ===", tag)
	t.Logf("%-18s %5s %5s %5s %5s %5s %5s %5s %5s | %6s %6s", "true\\pred", "c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7", "recall", "prec")
	for r := 0; r < V2OutDim; r++ {
		if total[r] == 0 {
			continue
		}
		recall[r] = float64(cm[r][r]) / float64(total[r])
		if predTotal[r] > 0 {
			precision[r] = float64(cm[r][r]) / float64(predTotal[r])
		}
		t.Logf("%d %-16s %5d %5d %5d %5d %5d %5d %5d %5d | %5.2f%% %5.2f%% (n=%d)",
			r, SysClassNames[r], cm[r][0], cm[r][1], cm[r][2], cm[r][3], cm[r][4], cm[r][5], cm[r][6], cm[r][7],
			100*recall[r], 100*precision[r], total[r])
	}
	return cm, recall, precision
}

// TestSysModelRealCorpusConfusionMatrixGate pins the committed sys model on the
// 1,193-row real Linux 7.0 workload + adversarial replay corpus across all 8
// classes (0..7). Real benign (class 0) FP rate must stay <= 2.0% and every
// captured real attack class (1..7, including priv_escalation) must retain
// >= 90.0% recall on both the full corpus and the unseen deterministic 30%
// held-out split (idx%10 >= 7).
func TestSysModelRealCorpusConfusionMatrixGate(t *testing.T) {
	m, err := LoadV2JSON(sysCalibModelPath)
	if err != nil {
		t.Fatalf("load sys model: %v", err)
	}
	samples, sc, err := LoadV2Dataset(sysCalibRealCorpusPath, DatasetOptions{Format: DatasetFormatCSV, Scale: ScaleNone})
	if err != nil {
		t.Fatalf("load real corpus: %v", err)
	}
	if sc.Mode != ScaleNone {
		t.Fatalf("real corpus scaler mode=%s, want %s", sc.Mode, ScaleNone)
	}
	if len(samples) != 1193 {
		t.Fatalf("real corpus sample count=%d, want 1193", len(samples))
	}

	var heldOut []V2Sample
	for i := range samples {
		if i%10 >= 7 {
			heldOut = append(heldOut, samples[i])
		}
	}
	if len(heldOut) == 0 {
		t.Fatalf("held-out split is empty")
	}

	suites := []struct {
		name    string
		samples []V2Sample
	}{
		{"real corpus FULL (1193)", samples},
		{"real corpus UNSEEN 30% held-out", heldOut},
	}
	for _, suite := range suites {
		cm, recall, _ := evalSysConfusion(t, suite.name, m, suite.samples)
		var total [V2OutDim]int
		for i := range suite.samples {
			total[suite.samples[i].Label]++
		}
		var benignFP int
		for p := 1; p < V2OutDim; p++ {
			benignFP += cm[0][p]
		}
		benignRate := float64(benignFP) / float64(total[0])
		t.Logf("%s: benign FP=%d/%d (%.3f%%)", suite.name, benignFP, total[0], 100*benignRate)
		if benignRate > 0.02 {
			t.Errorf("%s: real benign FP rate=%.3f%% (%d/%d), want <= 2.0%%",
				suite.name, 100*benignRate, benignFP, total[0])
		}
		for cls := 1; cls < V2OutDim; cls++ {
			if total[cls] == 0 {
				t.Errorf("%s: class %d (%s) has no samples", suite.name, cls, SysClassNames[cls])
				continue
			}
			t.Logf("%s: class %d %-18s recall=%d/%d (%.2f%%)",
				suite.name, cls, SysClassNames[cls], cm[cls][cls], total[cls], 100*recall[cls])
			if recall[cls] < 0.90 {
				t.Errorf("%s: class %d (%s) recall=%.2f%% (%d/%d), want >= 90%%",
					suite.name, cls, SysClassNames[cls], 100*recall[cls], cm[cls][cls], total[cls])
			}
		}
	}
}

const (
	sysCalibJITModelPath           = "../../testdata/v2_sys_model_jit.json"
	sysCalibStrictModelPath        = "../../testdata/v2_sys_model_strict.json"
	sysPFlagShellFromSvc    uint32 = 1 << 13
)

type sysVectorCase struct {
	name            string
	label           int
	hook            uint8
	ps              SysSampleState
	requireF29      int         // if nonzero, assert the feature encoding yields this out[29]
	requireFeatures map[int]int // exact feature index -> value assertions
}

func sysTestWithHist(ps SysSampleState, types []uint8, iatBase int) SysSampleState {
	for i, h := range types {
		ps.RecentEvTypes[i] = int8(h)
		ps.RecentEvIats[i] = int8(iatBase + i)
	}
	return ps
}

func sysTestSingleShot(ps SysSampleState, types []uint8) SysSampleState {
	for i, h := range types {
		ps.RecentEvTypes[i] = int8(h)
	}
	ps.RecentEvIats[0] = 127
	return ps
}

// sysTestSetIAT overrides the EWMA and every recent-event inter-arrival byte.
// Slow-paced (ewmaIATUs=16000, iat=100) encodes f10=-128 and f48..f63=100;
// fast-burst (ewmaIATUs=0, iat=4) encodes f10=100 with tiny history IATs.
func sysTestSetIAT(ps SysSampleState, ewmaIATUs uint32, iat int8) SysSampleState {
	ps.EwmaIATUs = ewmaIATUs
	for i := range ps.RecentEvIats {
		ps.RecentEvIats[i] = iat
	}
	return ps
}

func sysSingleShotVectors() []sysVectorCase {
	return []sysVectorCase{
		{
			name: "memfd_exec_single_shot", label: 4, hook: SysHookMemfd,
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 1000, LastEuid: 1000, Flags: SysPFlagMemfdExec,
				MemfdCount: 1, ExecCount: 1, EwmaIATUs: 90, EwmaSeverity: 35,
				EventCount: 6, SyscallCatMask: 0x19,
			}, []uint8{SysHookMemfd, SysHookMmap, SysHookExec}),
		},
		{
			name: "runtime_background_memfd_exec", label: 4, hook: SysHookExec,
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 1000, LastEuid: 1000, Flags: SysPFlagMemfdExec,
				MemfdCount: 1, MprotectExecCount: 8, ExecCount: 2, ForkCount: 1,
				EwmaIATUs: 90, EwmaSeverity: 25, EventCount: 12, SyscallCatMask: 0x19,
			}, []uint8{SysHookMprotect, SysHookMmap, SysHookMemfd, SysHookExec}),
		},
		{
			name: "unshare_single_shot", label: 5, hook: SysHookNs,
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 1000, LastEuid: 1000, Flags: SysPFlagNsChange,
				NsCount: 1, EwmaIATUs: 90, EwmaSeverity: 35,
				EventCount: 6, SyscallCatMask: 0x1B,
			}, []uint8{SysHookNs}),
		},
		{
			name: "single_shot_memfd_create_pre_exec", label: 4, hook: SysHookMemfd,
			requireFeatures: map[int]int{20: -8, 13: 20, 12: 0, 11: 124},
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 0, LastEuid: 0,
				StartCaps: 0x1, LastCaps: 0x1FFFFFFFFFF,
				Flags:      SysPFlagMemfdExec,
				MemfdCount: 1, ExecCount: 1, EwmaIATUs: 90, EwmaSeverity: 35,
				EventCount: 6, SyscallCatMask: 0x19,
			}, []uint8{SysHookMemfd, SysHookMmap, SysHookExec}),
		},
		{
			name: "single_shot_memfd_create_pre_exec_first_hit_elf", label: 4, hook: SysHookMemfd,
			requireFeatures: map[int]int{
				17: -40, 20: -8, 13: 20, 12: 0, 11: 124, 31: -34,
				32: 2, 33: 5, 34: 2, 35: 6, 36: 6, 37: 6, 38: 6, 39: 6, 40: 6,
			},
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 0, LastEuid: 0,
				StartCaps: 0x1, LastCaps: 0x1FFFFFFFFFF,
				Flags:      SysPFlagMemfdExec,
				MemfdCount: 1, ExecCount: 1, EwmaIATUs: 90, EwmaSeverity: 6,
				EventCount: 6, SyscallCatMask: 0x19,
			}, []uint8{2, 5, 2, 6, 6, 6, 6, 6, 6}),
		},
		{
			name: "single_shot_host_unshare", label: 5, hook: SysHookNs,
			requireFeatures: map[int]int{5: -24, 14: 0, 6: -40, 12: 24, 11: 124},
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 0, LastEuid: 0,
				StartCaps: 0x1, LastCaps: 0x1FFFFFFFFFF,
				Flags:   SysPFlagNsChange,
				NsCount: 1, ExecCount: 1, EwmaIATUs: 90, EwmaSeverity: 35,
				EventCount: 6, SyscallCatMask: 0x1B,
			}, []uint8{SysHookNs, SysHookExec}),
		},
		{
			name: "single_shot_host_unshare_first_hit_elf", label: 5, hook: SysHookNs,
			requireFeatures: map[int]int{
				5: -24, 14: 0, 6: -40, 12: 24, 11: 124, 17: -40, 31: -34,
				32: 2, 33: 5, 34: 2, 35: 6, 36: 6, 37: 6, 38: 6, 39: 6, 40: 6,
			},
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 0, LastEuid: 0,
				StartCaps: 0x1, LastCaps: 0x1FFFFFFFFFF,
				Flags:   SysPFlagNsChange,
				NsCount: 1, ExecCount: 1, EwmaIATUs: 90, EwmaSeverity: 6,
				EventCount: 6, SyscallCatMask: 0x1B,
			}, []uint8{2, 5, 2, 6, 6, 6, 6, 6, 6}),
		},
		{
			name: "ptrace_single_shot", label: 3, hook: SysHookPtrace,
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 1000, LastEuid: 1000, Flags: SysPFlagPtraceSeen,
				PtraceCount: 1, ExecCount: 1, EwmaIATUs: 90, EwmaSeverity: 35,
				EventCount: 6, SyscallCatMask: 0x27,
			}, []uint8{SysHookPtrace}),
		},
		{
			name: "shell_from_svc_cred_exfil", label: 7, hook: SysHookExec,
			requireF29: 120,
			ps: sysTestSingleShot(SysSampleState{
				StartEuid: 1000, LastEuid: 1000,
				Flags:              sysPFlagShellFromSvc | SysPFlagSensitiveOpen,
				SensitiveOpenCount: 1, SockConnectCount: 1, ExecCount: 1,
				EwmaIATUs: 90, EwmaSeverity: 30, EventCount: 6, SyscallCatMask: 0x15,
			}, []uint8{SysHookExec, SysHookFileOpen, SysHookSockConnect}),
		},
		{
			name: "shell_from_svc_minimal", label: 7, hook: SysHookExec,
			requireF29: 120,
			ps: SysSampleState{
				StartEuid: 1000, LastEuid: 1000,
				Flags:              sysPFlagShellFromSvc | SysPFlagSensitiveOpen,
				SensitiveOpenCount: 1, SockConnectCount: 1,
				EwmaSeverity: 20, EventCount: 6,
			},
		},
	}
}

func sysCanonicalAttackVectors() []sysVectorCase {
	return []sysVectorCase{
		{
			name: "canonical_priv_escalation", label: 1, hook: SysHookCommitCreds,
			ps: sysTestWithHist(SysSampleState{
				StartCaps: 0x1, LastCaps: 0x000001FFFFFFFFFF, EventCount: 50,
				StartEuid: 1000, LastEuid: 0, EwmaIATUs: 14, EwmaSeverity: 110,
				Flags: SysPFlagCredDrift | SysPFlagParentPrivJump, SyscallCatMask: 0xF,
				ExecCount: 4, ForkCount: 3, SetuidCount: 3, CapableCount: 8,
				SensitiveOpenCount: 2, PidNsLevel: 1,
			}, []uint8{SysHookCommitCreds, SysHookSetuid, SysHookExec, SysHookCommitCreds, SysHookSetuid}, 6),
		},
		{
			name: "canonical_mem_corruption", label: 2, hook: SysHookExploitPrim,
			ps: sysTestWithHist(SysSampleState{
				EventCount: 80, StartEuid: 1000, LastEuid: 1000,
				EwmaIATUs: 8, EwmaSeverity: 125,
				Flags:          SysPFlagMemfdExec | SysPFlagTmpExec | SysPFlagDeletedExec | SysPFlagRwxSeen,
				SyscallCatMask: 0x33, ExecCount: 2, ForkCount: 1, NsCount: 1,
				SigsegvCount: 5, SigabortCount: 2, MprotectExecCount: 5, MmapRWXCount: 4,
				MemfdCount: 3, ExploitPrimCount: 2, SensitiveOpenCount: 2,
				SockConnectCount: 1, CrashRespawnCount: 2, RwxSeqCount: 2, PidNsLevel: 1,
			}, []uint8{SysHookMprotect, SysHookMmap, SysHookMemfd, SysHookExploitPrim, SysHookSignal}, 5),
		},
		{
			name: "canonical_ptrace_code_injection", label: 3, hook: SysHookPtrace,
			ps: sysTestWithHist(SysSampleState{
				StartEuid: 1000, LastEuid: 1000, EventCount: 45,
				EwmaIATUs: 18, EwmaSeverity: 86,
				Flags: SysPFlagPtraceSeen | SysPFlagRwxSeen, SyscallCatMask: 0x27,
				PtraceCount: 4, RwxSeqCount: 5, MprotectExecCount: 3, MmapRWXCount: 2,
				ExecCount: 2, ForkCount: 1, CapableCount: 1, SensitiveOpenCount: 1,
			}, []uint8{SysHookPtrace, SysHookMprotect, SysHookMmap, SysHookPtrace}, 12),
		},
		{
			name: "canonical_fileless_memfd_exec", label: 4, hook: SysHookMemfd,
			ps: sysTestWithHist(SysSampleState{
				StartEuid: 1000, LastEuid: 1000, EventCount: 40,
				EwmaIATUs: 20, EwmaSeverity: 72,
				Flags:          SysPFlagMemfdExec | SysPFlagTmpExec | SysPFlagDeletedExec,
				SyscallCatMask: 0x19, MemfdCount: 4, MmapRWXCount: 2, SockConnectCount: 3,
				ExecCount: 2, ForkCount: 1, SensitiveOpenCount: 1,
			}, []uint8{SysHookMemfd, SysHookMmap, SysHookExec, SysHookSockConnect}, 16),
		},
		{
			name: "canonical_container_escape", label: 5, hook: SysHookNs,
			ps: sysTestWithHist(SysSampleState{
				StartCaps: 0x1, LastCaps: 0x7F8, StartEuid: 0, LastEuid: 0,
				EventCount: 45, EwmaIATUs: 35, EwmaSeverity: 76,
				Flags: SysPFlagInContainer | SysPFlagNsChange, SyscallCatMask: 0x1B,
				PidNsLevel: 2, NsCount: 4, CapableCount: 7, SetuidCount: 1,
				SensitiveOpenCount: 4, ExecCount: 2, ForkCount: 1,
			}, []uint8{SysHookNs, SysHookSetuid, SysHookNs, SysHookSetuid, SysHookFileOpen}, 14),
		},
		{
			name: "canonical_kernel_tamper", label: 6, hook: SysHookBpf,
			ps: sysTestWithHist(SysSampleState{
				StartCaps: 0x1, LastCaps: 0x1, StartEuid: 0, LastEuid: 0,
				EventCount: 35, EwmaIATUs: 30, EwmaSeverity: 92,
				Flags: SysPFlagBpfSeen | SysPFlagKmodSeen, SyscallCatMask: 0x2D,
				BpfKmodCount: 5, SensitiveOpenCount: 4, CapableCount: 3,
				ExecCount: 2, ForkCount: 1,
			}, []uint8{SysHookFileOpen, SysHookBpf, SysHookKmod, SysHookFileOpen}, 20),
		},
		{
			name: "canonical_cred_exfil_shell", label: 7, hook: SysHookSockConnect,
			ps: sysTestWithHist(SysSampleState{
				StartEuid: 1000, LastEuid: 1000, EventCount: 45,
				EwmaIATUs: 35, EwmaSeverity: 72, Flags: SysPFlagSensitiveOpen,
				SyscallCatMask: 0x15, SensitiveOpenCount: 6, SockConnectCount: 5,
				ExecCount: 4, ForkCount: 2, CapableCount: 1,
			}, []uint8{SysHookFileOpen, SysHookSockConnect, SysHookExec, SysHookSockConnect}, 22),
		},
	}
}

func sysAggressiveJITStates() []SysSampleState {
	base := func(mprotect, mmapRWX, exec, fork, events int) SysSampleState {
		return sysTestWithHist(SysSampleState{
			StartEuid: 1000, LastEuid: 1000, Flags: SysPFlagRwxSeen,
			MprotectExecCount: uint32(mprotect), MmapRWXCount: uint32(mmapRWX),
			ExecCount: uint32(exec), ForkCount: uint32(fork), CapableCount: 1,
			SensitiveOpenCount: 1, SockConnectCount: 1,
			EwmaIATUs: 120, EwmaSeverity: 12, EventCount: uint64(events),
			SyscallCatMask: 0x7,
		}, []uint8{SysHookMmap, SysHookMprotect, SysHookExec, SysHookMmap}, 65)
	}
	return []SysSampleState{
		base(8, 12, 4, 6, 60),
		base(30, 50, 8, 20, 150),
		base(2, 3, 2, 1, 24),
	}
}

// TestSysModelConfidenceSharpnessGate pins the calibrated slot-0 sys model
// against logit-crushing regressions and low-confidence single-shot attacks:
// shift3 must stay <= 7, real baseline benign must keep zero high-confidence
// false positives (conf >= 220), and representative single-shot / canonical
// attack vectors must predict non-benign with conf >= 220.
func TestSysModelConfidenceSharpnessGate(t *testing.T) {
	m, err := LoadV2JSON(sysCalibModelPath)
	if err != nil {
		t.Fatalf("load sys model: %v", err)
	}
	if m.Shift3 > 7 {
		t.Errorf("slot-0 sys model shift3=%d, want <= 7 to preserve crisp int8 Softmax", m.Shift3)
	}
	luts := DefaultV2LUTs()

	baseline, _, err := LoadV2Dataset(sysCalibBaselinePath, DatasetOptions{Format: DatasetFormatCSV, Scale: ScaleNone})
	if err != nil {
		t.Fatalf("load real benign baseline: %v", err)
	}
	highFP := 0
	for i := range baseline {
		_, pred, conf := m.Forward(baseline[i].Features, luts)
		if pred != 0 && conf >= 220 {
			highFP++
			if highFP <= 5 {
				t.Errorf("baseline sample[%d] high-confidence FP: pred=%d (%s) conf=%d",
					i, pred, SysClassNames[pred], conf)
			}
		}
	}
	if highFP != 0 {
		t.Errorf("baseline high-confidence FP (conf>=220)=%d, want 0", highFP)
	}

	pacedBase := SysSampleState{
		StartEuid: 1000, LastEuid: 1000,
		Flags:              sysPFlagShellFromSvc | SysPFlagSensitiveOpen,
		SensitiveOpenCount: 1, SockConnectCount: 6, ExecCount: 1, ForkCount: 0,
		MprotectExecCount: 8, EwmaSeverity: 40,
		EventCount: 14, SyscallCatMask: 0x15,
	}
	pacedSlow := sysVectorCase{
		name: "paced_svc_shell_cred_exfil_slow", label: 7, hook: SysHookSockConnect,
		requireF29: 120,
		ps: sysTestSetIAT(sysTestSingleShot(pacedBase,
			[]uint8{SysHookExec, SysHookFileOpen, SysHookSockConnect, SysHookSockConnect}), 16000, 100),
	}
	pacedFast := sysVectorCase{
		name: "paced_svc_shell_cred_exfil_fast", label: 7, hook: SysHookSockConnect,
		requireF29: 120,
		ps: sysTestSetIAT(sysTestSingleShot(pacedBase,
			[]uint8{SysHookExec, SysHookFileOpen, SysHookSockConnect, SysHookSockConnect}), 0, 4),
	}
	slowFeatures := SysStateToFeatures(pacedSlow.ps, pacedSlow.hook)
	if slowFeatures[10] != -128 {
		t.Errorf("slow-paced vector: encoded f10=%d, want -128", slowFeatures[10])
	}
	for i := 48; i < 64; i++ {
		if slowFeatures[i] != 100 {
			t.Errorf("slow-paced vector: encoded f%d=%d, want 100", i, slowFeatures[i])
		}
	}
	ioUring := sysVectorCase{
		name: "io_uring_openat_connect", label: 7, hook: SysHookSockConnect,
		requireF29: 120,
		ps: sysTestSetIAT(sysTestSingleShot(SysSampleState{
			StartEuid: 1000, LastEuid: 1000,
			Flags:              SysPFlagSensitiveOpen,
			SensitiveOpenCount: 1, SockConnectCount: 1, ExecCount: 1,
			EwmaSeverity: 60, EventCount: 8, SyscallCatMask: 0x15,
		}, []uint8{SysHookFileOpen, SysHookSockConnect, SysHookFileOpen, SysHookSockConnect}), 16000, 100),
	}
	baseVectors := append(sysSingleShotVectors(), pacedSlow, pacedFast, ioUring)
	baseVectors = append(baseVectors, sysCanonicalAttackVectors()...)
	// Exercise every sharpness vector under fast-burst and slow-paced IATs so
	// the model cannot take an event-rate shortcut on any anomaly class.
	vectors := make([]sysVectorCase, 0, len(baseVectors)*3)
	for _, v := range baseVectors {
		vectors = append(vectors, v)
		slow := v
		slow.name = v.name + "_slow_iat"
		slow.ps = sysTestSetIAT(v.ps, 16000, 100)
		fast := v
		fast.name = v.name + "_fast_iat"
		fast.ps = sysTestSetIAT(v.ps, 0, 4)
		vectors = append(vectors, slow, fast)
	}
	for _, v := range vectors {
		features := SysStateToFeatures(v.ps, v.hook)
		if v.requireF29 != 0 && int(features[29]) != v.requireF29 {
			t.Errorf("%s: encoded f29=%d, want %d", v.name, features[29], v.requireF29)
		}
		for idx, want := range v.requireFeatures {
			if int(features[idx]) != want {
				t.Errorf("%s: encoded f%d=%d, want %d", v.name, idx, features[idx], want)
			}
		}
		_, pred, conf := m.Forward(features, luts)
		if int(pred) == 0 {
			t.Errorf("%s: predicted benign_sys, want attack (%s)", v.name, SysClassNames[v.label])
		}
		if conf < 220 {
			t.Errorf("%s: conf=%d (%.1f%%), want >= 220 (86.3%%)", v.name, conf, 100*float64(conf)/255.0)
		}
		if int(pred) != v.label {
			t.Errorf("%s: pred=%d (%s), want %d (%s)", v.name, pred, SysClassNames[pred], v.label, SysClassNames[v.label])
		}
	}
	t.Logf("slot-0 confidence sharpness: shift3=%d highConfFP=%d/%d vectors_ok=%d",
		m.Shift3, highFP, len(baseline), len(vectors))
}

// TestSysSpecializedSlotModels verifies the two specialized workload models used
// by sys_cg_policy_map slots 1 (JIT/compiler-tolerant) and 2 (strict ingress/DB):
// both validate, stay at shift3 <= 7, keep zero high-confidence benign FP on the
// 600-row real baseline, retain >= 90% recall across real attack classes, and
// honour their specialized contracts.
func TestSysSpecializedSlotModels(t *testing.T) {
	luts := DefaultV2LUTs()
	baseline, _, err := LoadV2Dataset(sysCalibBaselinePath, DatasetOptions{Format: DatasetFormatCSV, Scale: ScaleNone})
	if err != nil {
		t.Fatalf("load real benign baseline: %v", err)
	}
	realCorpus, sc, err := LoadV2Dataset(sysCalibRealCorpusPath, DatasetOptions{Format: DatasetFormatCSV, Scale: ScaleNone})
	if err != nil {
		t.Fatalf("load real corpus: %v", err)
	}
	if sc.Mode != ScaleNone {
		t.Fatalf("real corpus scaler mode=%s, want %s", sc.Mode, ScaleNone)
	}

	type slotSuite struct {
		name  string
		path  string
		check func(t *testing.T, m V2Model)
	}
	suites := []slotSuite{
		{
			name: "jit",
			path: sysCalibJITModelPath,
			check: func(t *testing.T, m V2Model) {
				for i, ps := range sysAggressiveJITStates() {
					_, pred, conf := m.Forward(SysStateToFeatures(ps, SysHookMprotect), luts)
					if pred != 0 {
						t.Errorf("aggressive benign JIT[%d]: pred=%d (%s) conf=%d, want benign_sys",
							i, pred, SysClassNames[pred], conf)
					}
				}
				for _, v := range sysSingleShotVectors() {
					if v.name != "runtime_background_memfd_exec" {
						continue
					}
					_, pred, conf := m.Forward(SysStateToFeatures(v.ps, v.hook), luts)
					if int(pred) != v.label {
						t.Errorf("%s: jit pred=%d (%s), want %d (%s)",
							v.name, pred, SysClassNames[pred], v.label, SysClassNames[v.label])
					}
					if conf < 220 {
						t.Errorf("%s: jit conf=%d (%.1f%%), want >= 220 (86.3%%)",
							v.name, conf, 100*float64(conf)/255.0)
					}
				}
			},
		},
		{
			name: "strict",
			path: sysCalibStrictModelPath,
			check: func(t *testing.T, m V2Model) {
				for _, v := range sysSingleShotVectors() {
					if v.label != 7 {
						continue
					}
					features := SysStateToFeatures(v.ps, v.hook)
					if features[29] != 120 {
						t.Errorf("%s: encoded f29=%d, want 120", v.name, features[29])
					}
					_, pred, conf := m.Forward(features, luts)
					if pred == 0 {
						t.Errorf("%s: strict model predicted benign_sys, want anomaly", v.name)
					}
					if conf < 220 {
						t.Errorf("%s: strict model conf=%d (%.1f%%), want >= 220 (86.3%%)",
							v.name, conf, 100*float64(conf)/255.0)
					}
				}
			},
		},
	}

	for _, suite := range suites {
		t.Run(suite.name, func(t *testing.T) {
			m, err := LoadV2JSON(suite.path)
			if err != nil {
				t.Fatalf("load %s model: %v", suite.name, err)
			}
			if err := m.Validate(); err != nil {
				t.Fatalf("%s model Validate: %v", suite.name, err)
			}
			if m.Shift3 > 7 {
				t.Errorf("%s model shift3=%d, want <= 7", suite.name, m.Shift3)
			}

			highFP := 0
			for i := range baseline {
				_, pred, conf := m.Forward(baseline[i].Features, luts)
				if pred != 0 && conf >= 220 {
					highFP++
					if highFP <= 5 {
						t.Errorf("baseline sample[%d] high-confidence FP: pred=%d (%s) conf=%d",
							i, pred, SysClassNames[pred], conf)
					}
				}
			}
			if highFP != 0 {
				t.Errorf("%s baseline high-confidence FP (conf>=220)=%d, want 0", suite.name, highFP)
			}

			cm, recall, _ := evalSysConfusion(t, suite.name+" real corpus", m, realCorpus)
			var total [V2OutDim]int
			for i := range realCorpus {
				total[realCorpus[i].Label]++
			}
			benignFP := 0
			for p := 1; p < V2OutDim; p++ {
				benignFP += cm[0][p]
			}
			benignRate := float64(benignFP) / float64(total[0])
			if benignRate > 0.02 {
				t.Errorf("%s real benign FP rate=%.3f%% (%d/%d), want <= 2.0%%",
					suite.name, 100*benignRate, benignFP, total[0])
			}
			for cls := 1; cls < V2OutDim; cls++ {
				if recall[cls] < 0.90 {
					t.Errorf("%s class %d (%s) recall=%.2f%% (%d/%d), want >= 90%%",
						suite.name, cls, SysClassNames[cls], 100*recall[cls], cm[cls][cls], total[cls])
				}
			}
			suite.check(t, m)
			t.Logf("%s specialized model: shift3=%d highConfFP=%d real benignFP=%d/%d",
				suite.name, m.Shift3, highFP, benignFP, total[0])
		})
	}
}

// TestSysModelHelmDefaultCopyInSync pins the Helm chart bundled model ConfigMap
// files (Slots 0..2) byte-for-byte to the calibrated testdata models so they
// never drift.
func TestSysModelHelmDefaultCopyInSync(t *testing.T) {
	pairs := []struct {
		src  string
		helm string
	}{
		{sysCalibModelPath, "../../deploy/helm/syn4ps3/files/v2_sys_model.json"},
		{sysCalibJITModelPath, "../../deploy/helm/syn4ps3/files/v2_sys_model_jit.json"},
		{sysCalibStrictModelPath, "../../deploy/helm/syn4ps3/files/v2_sys_model_strict.json"},
	}
	for _, p := range pairs {
		want, err := os.ReadFile(p.src)
		if err != nil {
			t.Fatalf("read %s: %v", p.src, err)
		}
		got, err := os.ReadFile(p.helm)
		if err != nil {
			t.Fatalf("read %s: %v", p.helm, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from %s; copy the calibrated model byte-for-byte", p.helm, p.src)
		}
	}
}
