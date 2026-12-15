package nn

import (
	"math"
	"path/filepath"
	"testing"
)

func sysGoldenBenign() SysSampleState {
	ps := SysSampleState{
		EventCount:         12,
		StartEuid:          101,
		LastEuid:           101,
		EwmaIATUs:          40,
		EwmaSeverity:       10,
		Flags:              0,
		SyscallCatMask:     0x1,
		ExecCount:          1,
		ForkCount:          2,
		CapableCount:       1,
		SensitiveOpenCount: 1,
		SockConnectCount:   2,
	}
	for i := range 16 {
		if i < 4 {
			ps.RecentEvTypes[i] = int8(SysHookExec)
		}
		ps.RecentEvIats[i] = 40
	}
	return ps
}

func sysGoldenPrivEscalation() SysSampleState {
	ps := SysSampleState{
		StartCaps:          0x1,
		LastCaps:           0x000001FFFFFFFFFF,
		EventCount:         50,
		StartEuid:          1000,
		LastEuid:           0,
		EwmaIATUs:          15,
		EwmaSeverity:       110,
		Flags:              SysPFlagCredDrift | SysPFlagParentPrivJump,
		SyscallCatMask:     0x0F,
		ExecCount:          4,
		ForkCount:          3,
		SetuidCount:        3,
		CapableCount:       8,
		SensitiveOpenCount: 2,
		PidNsLevel:         1,
	}
	histTypes := [16]int8{
		int8(SysHookCommitCreds), int8(SysHookSetuid), int8(SysHookExec),
		int8(SysHookCommitCreds), int8(SysHookSetuid), int8(SysHookCommitCreds),
	}
	for i := range 16 {
		ps.RecentEvTypes[i] = histTypes[i]
		ps.RecentEvIats[i] = int8(5 + i)
	}
	return ps
}

func sysGoldenMemCorruption() SysSampleState {
	ps := SysSampleState{
		StartCaps:    0x0,
		LastCaps:     0x0,
		EventCount:   80,
		StartEuid:    1000,
		LastEuid:     1000,
		EwmaIATUs:    8,
		EwmaSeverity: 125,
		Flags: SysPFlagMemfdExec | SysPFlagTmpExec | SysPFlagDeletedExec |
			SysPFlagRwxSeen | SysPFlagPtraceSeen,
		SyscallCatMask:     0x33,
		ExecCount:          2,
		ForkCount:          1,
		NsCount:            1,
		SigsegvCount:       1,
		MprotectExecCount:  5,
		MmapRWXCount:       4,
		MemfdCount:         3,
		PtraceCount:        2,
		ExploitPrimCount:   2,
		SensitiveOpenCount: 2,
		BpfKmodCount:       1,
		SockConnectCount:   1,
		CrashRespawnCount:  1,
		RwxSeqCount:        6,
		PidNsLevel:         2,
	}
	histTypes := [16]int8{
		int8(SysHookMprotect), int8(SysHookMmap), int8(SysHookMemfd),
		int8(SysHookExploitPrim), int8(SysHookPtrace), int8(SysHookMprotect),
		int8(SysHookSignal),
	}
	for i := range 16 {
		ps.RecentEvTypes[i] = histTypes[i]
		ps.RecentEvIats[i] = int8(3 + i)
	}
	return ps
}

func TestSysStateToFeaturesGoldenParity(t *testing.T) {
	expBenign := [V2InDim]int8{
		-40, -40, -40, -40, -32, -40, -40, -40, -32, -32, 100, -40, -48, -40, -40, -34,
		-40, -40, -40, -40, -40, -40, -40, -40, -40, -40, -8, -40, -8, 120, -24, -30,
		2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
	}
	expPriv := [V2InDim]int8{
		120, 120, 127, 8, 24, -40, 90, 110, -8, -28, 100, 124, -24, -40, -40, -15,
		-40, -40, -40, -40, -40, -40, -40, -40, -40, -40, 24, -40, -40, -40, 24, 70,
		5, 10, 2, 5, 10, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
	}
	expMemc := [V2InDim]int8{
		-40, -40, -40, -40, -40, -24, 90, -40, -24, -36, 100, -40, 64, 120, 0, 0,
		-8, -40, 40, 24, 56, 100, 24, 24, 127, -8, 24, -8, -24, 120, 24, 85,
		6, 7, 8, 16, 9, 6, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
	}

	cases := []struct {
		name string
		ps   SysSampleState
		hook uint8
		exp  [V2InDim]int8
	}{
		{"golden_benign", sysGoldenBenign(), SysHookExec, expBenign},
		{"golden_priv_escalation", sysGoldenPrivEscalation(), SysHookCommitCreds, expPriv},
		{"golden_mem_corruption", sysGoldenMemCorruption(), SysHookExploitPrim, expMemc},
	}
	for _, tc := range cases {
		got := SysStateToFeatures(tc.ps, tc.hook)
		for i := range V2InDim {
			if got[i] != tc.exp[i] {
				t.Fatalf("%s feature[%d] = %d, want %d\n got=%v\nwant=%v",
					tc.name, i, got[i], tc.exp[i], got, tc.exp)
			}
		}
	}
}

func TestSysStateToFeaturesSaturation(t *testing.T) {
	ps := SysSampleState{
		StartCaps:          math.MaxUint64,
		LastCaps:           math.MaxUint64,
		EventCount:         math.MaxUint64,
		StartEuid:          math.MaxUint32,
		LastEuid:           math.MaxUint32,
		EwmaIATUs:          math.MaxUint32,
		EwmaSeverity:       math.MaxUint32,
		Flags:              math.MaxUint32,
		SyscallCatMask:     math.MaxUint32,
		ExecCount:          math.MaxUint32,
		ForkCount:          math.MaxUint32,
		SetuidCount:        math.MaxUint32,
		CapableCount:       math.MaxUint32,
		NsCount:            math.MaxUint32,
		SigsegvCount:       math.MaxUint32,
		SigabortCount:      math.MaxUint32,
		MprotectExecCount:  math.MaxUint32,
		MmapRWXCount:       math.MaxUint32,
		MemfdCount:         math.MaxUint32,
		PtraceCount:        math.MaxUint32,
		ExploitPrimCount:   math.MaxUint32,
		SensitiveOpenCount: math.MaxUint32,
		BpfKmodCount:       math.MaxUint32,
		SockConnectCount:   math.MaxUint32,
		CrashRespawnCount:  math.MaxUint32,
		RwxSeqCount:        math.MaxUint32,
		PidNsLevel:         0xFF,
	}
	for i := range 16 {
		ps.RecentEvTypes[i] = -128
		ps.RecentEvIats[i] = 127
	}
	got := SysStateToFeatures(ps, 255)
	for i := range V2InDim {
		if got[i] < -128 || got[i] > 127 {
			t.Fatalf("feature[%d]=%d out of int8 range", i, got[i])
		}
	}
	checks := map[int]int8{
		0: -40, 1: 120, 2: -40, 3: 127, 4: 127, 5: 127, 6: 90, 7: 110,
		8: 127, 9: 127, 10: -128, 11: 127, 12: 127, 13: 120, 14: 127, 15: 127,
		16: 127, 17: 127, 18: 127, 19: 127, 20: 127, 21: 100, 22: 127, 23: 127,
		24: 127, 25: 127, 26: 127, 27: 127, 28: 127, 29: 120, 30: 127, 31: 127,
	}
	for idx, want := range checks {
		if got[idx] != want {
			t.Fatalf("saturation feature[%d]=%d, want %d", idx, got[idx], want)
		}
	}
	for i := range 16 {
		if got[32+i] != -128 {
			t.Fatalf("feature[%d]=%d, want -128", 32+i, got[32+i])
		}
		if got[48+i] != 127 {
			t.Fatalf("feature[%d]=%d, want 127", 48+i, got[48+i])
		}
	}
}

func TestTrainV2SysModel(t *testing.T) {
	epochs := 180
	minAcc := 0.90
	if testing.Short() {
		epochs = 25
		minAcc = 0.70
	}
	m, rep, err := TrainV2SysModel(4242, epochs)
	if err != nil {
		t.Fatalf("TrainV2SysModel: %v", err)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("model.Validate: %v", err)
	}
	t.Logf("v2 sys-calibrated 64->32->16->8: float_acc=%.2f%% quant_acc=%.2f%% shifts=(%d,%d,%d)",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, m.Shift1, m.Shift2, m.Shift3)
	if rep.FloatAccuracy < minAcc {
		t.Fatalf("sys float accuracy too low: %.2f%% (min %.2f%%)", rep.FloatAccuracy*100, minAcc*100)
	}
	if rep.QuantAccuracy < minAcc {
		t.Fatalf("sys quantized accuracy too low: %.2f%% (min %.2f%%)", rep.QuantAccuracy*100, minAcc*100)
	}
}

func TestWriteSysSamplesCSVAndJSONL(t *testing.T) {
	samples := generateSysCalibratedDataset(99, 4)
	if len(samples) != 4*V2OutDim {
		t.Fatalf("unexpected sample count %d", len(samples))
	}
	dir := t.TempDir()

	csvPath := filepath.Join(dir, "sys.csv")
	if err := WriteSysSamplesCSV(csvPath, samples); err != nil {
		t.Fatalf("WriteSysSamplesCSV: %v", err)
	}
	gotCSV, scCSV, err := LoadV2Dataset(csvPath, DatasetOptions{Format: DatasetFormatAuto, Scale: ScaleAuto})
	if err != nil {
		t.Fatalf("LoadV2Dataset csv: %v", err)
	}
	if scCSV.Mode != ScaleNone {
		t.Fatalf("csv scaler mode = %q, want %q", scCSV.Mode, ScaleNone)
	}
	if len(gotCSV) != len(samples) {
		t.Fatalf("csv sample count %d, want %d", len(gotCSV), len(samples))
	}
	for i := range samples {
		if gotCSV[i].Features != samples[i].Features || gotCSV[i].Label != samples[i].Label {
			t.Fatalf("csv roundtrip mismatch at %d", i)
		}
	}

	jsonlPath := filepath.Join(dir, "sys.jsonl")
	if err := WriteSysSamplesJSONL(jsonlPath, samples); err != nil {
		t.Fatalf("WriteSysSamplesJSONL: %v", err)
	}
	gotJSONL, scJSONL, err := LoadV2Dataset(jsonlPath, DatasetOptions{Format: DatasetFormatAuto, Scale: ScaleAuto})
	if err != nil {
		t.Fatalf("LoadV2Dataset jsonl: %v", err)
	}
	if scJSONL.Mode != ScaleNone {
		t.Fatalf("jsonl scaler mode = %q, want %q", scJSONL.Mode, ScaleNone)
	}
	if len(gotJSONL) != len(samples) {
		t.Fatalf("jsonl sample count %d, want %d", len(gotJSONL), len(samples))
	}
	for i := range samples {
		if gotJSONL[i].Features != samples[i].Features || gotJSONL[i].Label != samples[i].Label {
			t.Fatalf("jsonl roundtrip mismatch at %d", i)
		}
	}
}
