package nn

import "testing"

func TestTrainV2AndQuantizeAccuracy(t *testing.T) {
	epochs := 200
	minAcc := 0.95
	if testing.Short() {
		epochs = 25
		minAcc = 0.70
	}
	rep, err := TrainV2AndQuantize(2026, epochs)
	if err != nil {
		t.Fatalf("TrainV2AndQuantize: %v", err)
	}
	t.Logf("v2 64->32->16->8 (GELU LUT + residual): float_acc=%.2f%% quant_acc=%.2f%% shifts=(%d,%d,%d)",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)

	if rep.FloatAccuracy < minAcc {
		t.Fatalf("v2 float accuracy too low: %.2f%% (min %.2f%%)", rep.FloatAccuracy*100, minAcc*100)
	}
	if rep.QuantAccuracy < minAcc {
		t.Fatalf("v2 quantized accuracy too low: %.2f%% (min %.2f%%)", rep.QuantAccuracy*100, minAcc*100)
	}
	if len(rep.EvalSubset) != 16 {
		t.Fatalf("expected 16 balanced eval samples (2 per class), got %d", len(rep.EvalSubset))
	}
}

func TestTrainV2FlowCalibratedAccuracy(t *testing.T) {
	epochs := 220
	minAcc := 0.95
	if testing.Short() {
		epochs = 25
		minAcc = 0.70
	}
	rep, err := TrainV2FlowCalibrated(4242, epochs)
	if err != nil {
		t.Fatalf("TrainV2FlowCalibrated: %v", err)
	}
	t.Logf("v2 flow-calibrated 64->32->16->8: float_acc=%.2f%% quant_acc=%.2f%% shifts=(%d,%d,%d)",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)

	if rep.FloatAccuracy < minAcc {
		t.Fatalf("flow float accuracy too low: %.2f%% (min %.2f%%)", rep.FloatAccuracy*100, minAcc*100)
	}
	if rep.QuantAccuracy < minAcc {
		t.Fatalf("flow quantized accuracy too low: %.2f%% (min %.2f%%)", rep.QuantAccuracy*100, minAcc*100)
	}
}

func TestTrainV2SwarmRouterAccuracy(t *testing.T) {
	epochs := 200
	minAcc := 0.98
	if testing.Short() {
		epochs = 20
		minAcc = 0.85
	}
	rep, err := TrainV2SwarmRouter(7777, epochs)
	if err != nil {
		t.Fatalf("TrainV2SwarmRouter: %v", err)
	}
	t.Logf("v2 swarm latent router (8 actions): float_acc=%.2f%% quant_acc=%.2f%% shifts=(%d,%d,%d)",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)

	if rep.FloatAccuracy < minAcc || rep.QuantAccuracy < minAcc {
		t.Fatalf("swarm router accuracy too low: float=%.2f%% quant=%.2f%%", rep.FloatAccuracy*100, rep.QuantAccuracy*100)
	}
}

func TestV2ValidationAndInt64Saturation(t *testing.T) {
	// Unknown flags must be rejected.
	m := V2Model{Flags: 0x80}
	if err := m.Validate(); err == nil {
		t.Fatalf("expected error for unknown V2Model.Flags=0x80")
	}

	// Extreme int32 biases must not wrap via 32-bit overflow.
	var sat V2Model
	sat.W1[0][0] = 127
	sat.B1[0] = 2147483647
	sat.W2[0][0] = 127
	sat.B2[0] = 2147483647
	sat.W3[0][0] = 127
	sat.B3[0] = 2147483647
	sat.W3[1][0] = -127
	sat.B3[1] = -2147483648
	var in [V2InDim]int8
	in[0] = 127
	out, pred, _ := sat.Forward(in, DefaultV2LUTs())
	if out[0] != 127 || out[1] != -128 || pred != 0 {
		t.Fatalf("int64 saturation failed: out=%v pred=%d", out, pred)
	}

	// Negative perClass must not panic.
	if got := GenerateV2Dataset(1, -5); got != nil {
		t.Fatalf("expected nil for negative perClass, got %d", len(got))
	}
}
