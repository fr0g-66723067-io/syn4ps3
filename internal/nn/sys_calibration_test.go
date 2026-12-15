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
