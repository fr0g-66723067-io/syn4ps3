package nn

import (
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
