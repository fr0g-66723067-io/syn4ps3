package nn

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
)

const (
	InDim    = 16
	HidDim   = 8
	OutDim   = 4
	MaxShift = 24

	// MaxJSONBytes caps untrusted JSON weight/sample file reads (16 MiB).
	MaxJSONBytes int64 = 16 * 1024 * 1024
)

func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds max allowed size %d bytes", path, maxBytes)
	}
	return data, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".syn4ps3-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func clampS32(v int64) int32 {
	if v < math.MinInt32 {
		return math.MinInt32
	}
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(v)
}

// Model defines the quantized 2-layer fixed-point MLP matching bpf/xdp_nn.c.
type Model struct {
	W1     [HidDim][InDim]int8  `json:"w1"`
	B1     [HidDim]int32        `json:"b1"`
	W2     [OutDim][HidDim]int8 `json:"w2"`
	B2     [OutDim]int32        `json:"b2"`
	Shift1 uint32               `json:"shift1"`
	Shift2 uint32               `json:"shift2"`
}

// LoadJSON reads and validates a quantized Model from a JSON file.
func LoadJSON(path string) (Model, error) {
	data, err := readFileBounded(path, MaxJSONBytes)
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
// Uses pure integer arithmetic: int8 inputs/weights, int64-clamped int32 accumulators,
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
		acc64 := int64(m.B1[h])
		for i := 0; i < InDim; i++ {
			acc64 += int64(input[i]) * int64(m.W1[h][i])
		}
		acc := clampS32(acc64) >> shift1
		if acc < 0 {
			acc = 0
		} else if acc > 127 {
			acc = 127
		}
		hidden[h] = int8(acc)
	}

	var out [OutDim]int8
	for o := 0; o < OutDim; o++ {
		acc64 := int64(m.B2[o])
		for h := 0; h < HidDim; h++ {
			acc64 += int64(hidden[h]) * int64(m.W2[o][h])
		}
		acc := clampS32(acc64) >> shift2
		if acc < -128 {
			acc = -128
		} else if acc > 127 {
			acc = 127
		}
		out[o] = int8(acc)
	}
	return out
}
