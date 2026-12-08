package nn

import "testing"

func TestTrainV2AndQuantizeAccuracy(t *testing.T) {
	rep, err := TrainV2AndQuantize(2026, 200)
	if err != nil {
		t.Fatalf("TrainV2AndQuantize: %v", err)
	}
	t.Logf("v2 64->32->16->8 (GELU LUT + residual): float_acc=%.2f%% quant_acc=%.2f%% shifts=(%d,%d,%d)",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)

	if rep.FloatAccuracy < 0.95 {
		t.Fatalf("v2 float accuracy too low: %.2f%%", rep.FloatAccuracy*100)
	}
	if rep.QuantAccuracy < 0.95 {
		t.Fatalf("v2 quantized accuracy too low: %.2f%%", rep.QuantAccuracy*100)
	}
	if len(rep.EvalSubset) != 16 {
		t.Fatalf("expected 16 balanced eval samples (2 per class), got %d", len(rep.EvalSubset))
	}
}

func TestTrainV2FlowCalibratedAccuracy(t *testing.T) {
	rep, err := TrainV2FlowCalibrated(4242, 220)
	if err != nil {
		t.Fatalf("TrainV2FlowCalibrated: %v", err)
	}
	t.Logf("v2 flow-calibrated 64->32->16->8: float_acc=%.2f%% quant_acc=%.2f%% shifts=(%d,%d,%d)",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)

	if rep.FloatAccuracy < 0.95 {
		t.Fatalf("flow float accuracy too low: %.2f%%", rep.FloatAccuracy*100)
	}
	if rep.QuantAccuracy < 0.95 {
		t.Fatalf("flow quantized accuracy too low: %.2f%%", rep.QuantAccuracy*100)
	}
}

func TestTrainV2SwarmRouterAccuracy(t *testing.T) {
	rep, err := TrainV2SwarmRouter(7777, 200)
	if err != nil {
		t.Fatalf("TrainV2SwarmRouter: %v", err)
	}
	t.Logf("v2 swarm latent router (8 actions): float_acc=%.2f%% quant_acc=%.2f%% shifts=(%d,%d,%d)",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)

	if rep.FloatAccuracy < 0.98 || rep.QuantAccuracy < 0.98 {
		t.Fatalf("swarm router accuracy too low: float=%.2f%% quant=%.2f%%", rep.FloatAccuracy*100, rep.QuantAccuracy*100)
	}
}
