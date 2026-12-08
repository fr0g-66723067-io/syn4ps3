package nn

import "testing"

func TestTrainAndQuantizeAccuracy(t *testing.T) {
	rep, err := TrainAndQuantize(1337, 250)
	if err != nil {
		t.Fatalf("TrainAndQuantize: %v", err)
	}
	t.Logf("float_acc=%.2f%% quant_acc=%.2f%% shift1=%d shift2=%d",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2)

	if rep.FloatAccuracy < 0.95 {
		t.Fatalf("float accuracy too low: %.2f%%", rep.FloatAccuracy*100)
	}
	if rep.QuantAccuracy < 0.95 {
		t.Fatalf("quantized accuracy too low: %.2f%%", rep.QuantAccuracy*100)
	}
	if len(rep.EvalSubset) != 16 {
		t.Fatalf("expected 16 eval samples, got %d", len(rep.EvalSubset))
	}
}
