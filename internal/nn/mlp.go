package nn

import (
	"encoding/json"
	"fmt"
	"os"
)

const (
	InDim    = 16
	HidDim   = 8
	OutDim   = 4
	MaxShift = 24
)

// Model defines the quantized 2-layer fixed-point MLP matching bpf/xdp_nn.c.
type Model struct {
	W1     [HidDim][InDim]int8 `json:"w1"`
	B1     [HidDim]int32       `json:"b1"`
	W2     [OutDim][HidDim]int8 `json:"w2"`
	B2     [OutDim]int32       `json:"b2"`
	Shift1 uint32              `json:"shift1"`
	Shift2 uint32              `json:"shift2"`
}

// LoadJSON reads and validates a quantized Model from a JSON file.
func LoadJSON(path string) (Model, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Model{}, fmt.Errorf("read model %s: %w", path, err)
	}
	var m Model
	if err := json.Unmarshal(data, &m); err != nil {
		return Model{}, fmt.Errorf("decode model %s: %w", path, err)
	}
	if err := m.Validate(); err != nil {
		return Model{}, fmt.Errorf("validate model %s: %w", path, err)
	}
	return m, nil
}

// Validate checks quantization shift bounds.
func (m Model) Validate() error {
	if m.Shift1 > MaxShift {
		return fmt.Errorf("shift1 %d exceeds max %d", m.Shift1, MaxShift)
	}
	if m.Shift2 > MaxShift {
		return fmt.Errorf("shift2 %d exceeds max %d", m.Shift2, MaxShift)
	}
	return nil
}

// Forward runs the exact fixed-point 2-layer MLP implemented in bpf/xdp_nn.c.
// Uses pure integer arithmetic: int8 inputs/weights, int32 accumulators,
// arithmetic right-shift scaling, integer ReLU, and int8 saturation.
func (m Model) Forward(input [InDim]int8) [OutDim]int8 {
	shift1 := m.Shift1
	if shift1 > MaxShift {
		shift1 = MaxShift
	}
	shift2 := m.Shift2
	if shift2 > MaxShift {
		shift2 = MaxShift
	}

	var hidden [HidDim]int8
	for h := 0; h < HidDim; h++ {
		acc := m.B1[h]
		for i := 0; i < InDim; i++ {
			acc += int32(input[i]) * int32(m.W1[h][i])
		}
		acc >>= shift1
		if acc < 0 {
			acc = 0
		} else if acc > 127 {
			acc = 127
		}
		hidden[h] = int8(acc)
	}

	var out [OutDim]int8
	for o := 0; o < OutDim; o++ {
		acc := m.B2[o]
		for h := 0; h < HidDim; h++ {
			acc += int32(hidden[h]) * int32(m.W2[o][h])
		}
		acc >>= shift2
		if acc < -128 {
			acc = -128
		} else if acc > 127 {
			acc = 127
		}
		out[o] = int8(acc)
	}
	return out
}
