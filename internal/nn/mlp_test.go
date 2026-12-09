package nn

import (
	"math"
	"testing"
)

func TestForwardFixedPointSemantics(t *testing.T) {
	var m Model
	// Hidden 0: sum of first 4 inputs, shift1=2
	m.W1[0][0], m.W1[0][1], m.W1[0][2], m.W1[0][3] = 2, 2, 2, 2
	m.B1[0] = 4
	// Hidden 1: negative response -> ReLU should clamp to 0
	m.W1[1][0] = -10
	m.B1[1] = -20
	// Hidden 2: positive saturation -> clamp to 127
	m.W1[2][0] = 100
	m.B1[2] = 1000

	m.Shift1 = 2
	m.Shift2 = 1

	// Output 0: +2 * h0
	m.W2[0][0] = 2
	// Output 1: negative saturation from h2
	m.W2[1][2] = -10
	// Output 2: positive saturation from h2
	m.W2[2][2] = 10
	// Output 3: arithmetic right shift on negative bias with zero hidden contribution
	m.B2[3] = -9 // -9 >> 1 == -5 (arithmetic right shift)

	in := [InDim]int8{10, 5, 3, 2}
	// h0: (4 + 2*(10+5+3+2)) >> 2 = 44 >> 2 = 11
	// h1: (-20 - 100) >> 2 = -30 -> ReLU 0
	// h2: (1000 + 1000) >> 2 = 500 -> clamp 127
	// out0: (2 * 11) >> 1 = 11
	// out1: (-10 * 127) >> 1 = -635 -> clamp -128
	// out2: (10 * 127) >> 1 = 635 -> clamp 127
	// out3: -9 >> 1 = -5
	got := m.Forward(in)
	want := [OutDim]int8{11, -128, 127, -5}
	if got != want {
		t.Fatalf("Forward mismatch: got %v, want %v", got, want)
	}
}

func TestValidateRejectsHugeShift(t *testing.T) {
	m := Model{Shift1: MaxShift + 1}
	if err := m.Validate(); err == nil {
		t.Fatalf("expected error for shift1=%d", m.Shift1)
	}
}

func TestForwardInt64BiasSaturationAndDatasets(t *testing.T) {
	var m Model
	m.W1[0][0] = 127
	m.B1[0] = math.MaxInt32
	m.W2[0][0] = 127
	m.B2[0] = math.MaxInt32
	m.W2[1][0] = -127
	m.B2[1] = math.MinInt32
	var in [InDim]int8
	in[0] = 127
	out := m.Forward(in)
	if out[0] != 127 || out[1] != -128 {
		t.Fatalf("expected saturated [+127,-128], got %v", out)
	}
	if got := GenerateTelemetryDataset(1, -3); got != nil {
		t.Fatalf("expected nil for negative perClass, got %d", len(got))
	}
}
