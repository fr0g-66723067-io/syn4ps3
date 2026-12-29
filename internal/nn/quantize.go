package nn

import (
	"encoding/json"
	"fmt"
	"math"
)

// FloatV1Weights represents externally trained floating-point weights for the v1
// 2-layer ReLU MLP (16 -> 8 -> 4), e.g. exported from PyTorch, JAX, or NumPy.
type FloatV1Weights struct {
	W1         [HidDim][InDim]float64  `json:"w1"`
	B1         [HidDim]float64         `json:"b1"`
	W2         [OutDim][HidDim]float64 `json:"w2"`
	B2         [OutDim]float64         `json:"b2"`
	InputScale float64                 `json:"input_scale,omitempty"` // default 127.0 (inputs scaled by x_int8 / input_scale)
}

// FloatV2Weights represents externally trained floating-point weights for the v2
// 3-layer MLP (64 -> 32 -> 16 -> 8) with optional GELU LUT and pooled residual skip.
type FloatV2Weights struct {
	W1          [V2H1Dim][V2InDim]float64  `json:"w1"`
	B1          [V2H1Dim]float64           `json:"b1"`
	W2          [V2H2Dim][V2H1Dim]float64  `json:"w2"`
	B2          [V2H2Dim]float64           `json:"b2"`
	W3          [V2OutDim][V2H2Dim]float64 `json:"w3"`
	B3          [V2OutDim]float64          `json:"b3"`
	InputScale  float64                    `json:"input_scale,omitempty"`  // default 127.0
	UseGELU     *bool                      `json:"use_gelu,omitempty"`     // default true
	UseResidual *bool                      `json:"use_residual,omitempty"` // default true
}

// QuantizeV1Report captures the quantized v1 Model plus calibration parity metrics.
type QuantizeV1Report struct {
	Model          Model   `json:"model"`
	CalibSamples   int     `json:"calib_samples"`
	FloatAccuracy  float64 `json:"float_accuracy"`
	QuantAccuracy  float64 `json:"quant_accuracy"`
	Top1Agreement  float64 `json:"top1_agreement"`
	MaxAbsLogitErr float64 `json:"max_abs_logit_err"`
}

// QuantizeV2Report captures the quantized v2 V2Model plus calibration parity metrics.
type QuantizeV2Report struct {
	Model          V2Model `json:"model"`
	CalibSamples   int     `json:"calib_samples"`
	FloatAccuracy  float64 `json:"float_accuracy"`
	QuantAccuracy  float64 `json:"quant_accuracy"`
	Top1Agreement  float64 `json:"top1_agreement"`
	MaxAbsLogitErr float64 `json:"max_abs_logit_err"`
}

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func (fw FloatV1Weights) effectiveInputScale() (float64, error) {
	if fw.InputScale == 0 {
		return 127.0, nil
	}
	if !isFinite(fw.InputScale) || fw.InputScale < 0 {
		return 0, fmt.Errorf("invalid input_scale %v (must be finite and >= 0)", fw.InputScale)
	}
	return fw.InputScale, nil
}

// Validate checks that all v1 float weights and biases are finite.
func (fw FloatV1Weights) Validate() error {
	if _, err := fw.effectiveInputScale(); err != nil {
		return err
	}
	for h := 0; h < HidDim; h++ {
		if !isFinite(fw.B1[h]) {
			return fmt.Errorf("w1/b1: non-finite b1[%d]", h)
		}
		for i := 0; i < InDim; i++ {
			if !isFinite(fw.W1[h][i]) {
				return fmt.Errorf("w1: non-finite w1[%d][%d]", h, i)
			}
		}
	}
	for o := 0; o < OutDim; o++ {
		if !isFinite(fw.B2[o]) {
			return fmt.Errorf("w2/b2: non-finite b2[%d]", o)
		}
		for h := 0; h < HidDim; h++ {
			if !isFinite(fw.W2[o][h]) {
				return fmt.Errorf("w2: non-finite w2[%d][%d]", o, h)
			}
		}
	}
	return nil
}

func (fw FloatV1Weights) forward(in [InDim]int8, inScale float64) (h [HidDim]float64, out [OutDim]float64) {
	invScale := 1.0 / inScale
	for j := 0; j < HidDim; j++ {
		acc := fw.B1[j]
		for i := 0; i < InDim; i++ {
			acc += fw.W1[j][i] * (float64(in[i]) * invScale)
		}
		if acc < 0 {
			acc = 0
		}
		h[j] = acc
	}
	for o := 0; o < OutDim; o++ {
		acc := fw.B2[o]
		for j := 0; j < HidDim; j++ {
			acc += fw.W2[o][j] * h[j]
		}
		out[o] = acc
	}
	return h, out
}

// LoadFloatV1WeightsJSON loads and validates an external FloatV1Weights JSON file.
func LoadFloatV1WeightsJSON(path string) (FloatV1Weights, error) {
	data, err := readFileBounded(path, MaxJSONBytes)
	if err != nil {
		return FloatV1Weights{}, fmt.Errorf("read float v1 weights %s: %w", path, err)
	}
	var fw FloatV1Weights
	if err := json.Unmarshal(data, &fw); err != nil {
		return FloatV1Weights{}, fmt.Errorf("decode float v1 weights %s: %w", path, err)
	}
	if err := fw.Validate(); err != nil {
		return FloatV1Weights{}, fmt.Errorf("validate float v1 weights %s: %w", path, err)
	}
	return fw, nil
}

// QuantizeV1 performs exact symmetric INT8 + power-of-2 shift quantization of externally
// trained FloatV1Weights to an XDP-ready Model. Optional calib samples calibrate hidden/logit
// ranges and compute float-vs-quantized parity metrics.
func QuantizeV1(fw FloatV1Weights, calib []Sample) (QuantizeV1Report, error) {
	if err := fw.Validate(); err != nil {
		return QuantizeV1Report{}, err
	}
	inScale, err := fw.effectiveInputScale()
	if err != nil {
		return QuantizeV1Report{}, err
	}

	maxW1, maxW2 := 1e-6, 1e-6
	for h := 0; h < HidDim; h++ {
		for i := 0; i < InDim; i++ {
			if a := math.Abs(fw.W1[h][i]); a > maxW1 {
				maxW1 = a
			}
		}
	}
	for o := 0; o < OutDim; o++ {
		for h := 0; h < HidDim; h++ {
			if a := math.Abs(fw.W2[o][h]); a > maxW2 {
				maxW2 = a
			}
		}
	}

	maxH, maxY := 1e-6, 1e-6
	if len(calib) > 0 {
		for _, s := range calib {
			h, logits := fw.forward(s.Features, inScale)
			for j := 0; j < HidDim; j++ {
				if h[j] > maxH {
					maxH = h[j]
				}
			}
			for o := 0; o < OutDim; o++ {
				if a := math.Abs(logits[o]); a > maxY {
					maxY = a
				}
			}
		}
	} else {
		// Analytical worst-case L1 activation upper bound when no calibration samples are given.
		xMax := 127.0 / inScale
		for h := 0; h < HidDim; h++ {
			row := math.Abs(fw.B1[h])
			for i := 0; i < InDim; i++ {
				row += math.Abs(fw.W1[h][i]) * xMax
			}
			if row > maxH {
				maxH = row
			}
		}
		for o := 0; o < OutDim; o++ {
			row := math.Abs(fw.B2[o])
			for h := 0; h < HidDim; h++ {
				row += math.Abs(fw.W2[o][h]) * maxH
			}
			if row > maxY {
				maxY = row
			}
		}
	}

	sW1 := 120.0 / maxW1
	sHTarget := 96.0 / maxH
	shift1 := clampShift(int(math.Ceil(math.Log2((sW1 * inScale) / sHTarget))))
	sHEff := (sW1 * inScale) / float64(uint64(1)<<shift1)

	sW2 := 120.0 / maxW2
	sYTarget := 96.0 / maxY
	shift2 := clampShift(int(math.Ceil(math.Log2((sW2 * sHEff) / sYTarget))))
	sYEff := (sW2 * sHEff) / float64(uint64(1)<<shift2)

	qm := Model{
		Shift1: shift1,
		Shift2: shift2,
	}
	for h := 0; h < HidDim; h++ {
		for i := 0; i < InDim; i++ {
			qm.W1[h][i] = int8(clampInt32(fw.W1[h][i]*sW1, -127, 127))
		}
		qm.B1[h] = clampInt32(fw.B1[h]*sW1*inScale, math.MinInt32/2, math.MaxInt32/2)
	}
	for o := 0; o < OutDim; o++ {
		for h := 0; h < HidDim; h++ {
			qm.W2[o][h] = int8(clampInt32(fw.W2[o][h]*sW2, -127, 127))
		}
		qm.B2[o] = clampInt32(fw.B2[o]*sW2*sHEff, math.MinInt32/2, math.MaxInt32/2)
	}
	if err := qm.Validate(); err != nil {
		return QuantizeV1Report{}, err
	}

	rep := QuantizeV1Report{
		Model:        qm,
		CalibSamples: len(calib),
	}
	if len(calib) > 0 {
		floatOK, quantOK, agree := 0, 0, 0
		for _, s := range calib {
			_, fl := fw.forward(s.Features, inScale)
			bestF := 0
			for o := 1; o < OutDim; o++ {
				if fl[o] > fl[bestF] {
					bestF = o
				}
			}
			ql := qm.Forward(s.Features)
			bestQ := Argmax(ql)
			if bestF == s.Label {
				floatOK++
			}
			if bestQ == s.Label {
				quantOK++
			}
			if bestF == bestQ {
				agree++
			}
			if sYEff > 0 {
				for o := 0; o < OutDim; o++ {
					errAbs := math.Abs(fl[o] - float64(ql[o])/sYEff)
					if errAbs > rep.MaxAbsLogitErr {
						rep.MaxAbsLogitErr = errAbs
					}
				}
			}
		}
		invN := 1.0 / float64(len(calib))
		rep.FloatAccuracy = float64(floatOK) * invN
		rep.QuantAccuracy = float64(quantOK) * invN
		rep.Top1Agreement = float64(agree) * invN
	}
	return rep, nil
}

func (fw FloatV2Weights) effectiveInputScale() (float64, error) {
	if fw.InputScale == 0 {
		return 127.0, nil
	}
	if !isFinite(fw.InputScale) || fw.InputScale < 0 {
		return 0, fmt.Errorf("invalid input_scale %v (must be finite and >= 0)", fw.InputScale)
	}
	return fw.InputScale, nil
}

func (fw FloatV2Weights) flags() uint32 {
	var flags uint32
	if fw.UseGELU == nil || *fw.UseGELU {
		flags |= V2FlagGELULUT
	}
	if fw.UseResidual == nil || *fw.UseResidual {
		flags |= V2FlagResidual
	}
	return flags
}

// Validate checks that all v2 float weights and biases are finite.
func (fw FloatV2Weights) Validate() error {
	if _, err := fw.effectiveInputScale(); err != nil {
		return err
	}
	for h := 0; h < V2H1Dim; h++ {
		if !isFinite(fw.B1[h]) {
			return fmt.Errorf("b1[%d] is not finite", h)
		}
		for i := 0; i < V2InDim; i++ {
			if !isFinite(fw.W1[h][i]) {
				return fmt.Errorf("w1[%d][%d] is not finite", h, i)
			}
		}
	}
	for j := 0; j < V2H2Dim; j++ {
		if !isFinite(fw.B2[j]) {
			return fmt.Errorf("b2[%d] is not finite", j)
		}
		for i := 0; i < V2H1Dim; i++ {
			if !isFinite(fw.W2[j][i]) {
				return fmt.Errorf("w2[%d][%d] is not finite", j, i)
			}
		}
	}
	for o := 0; o < V2OutDim; o++ {
		if !isFinite(fw.B3[o]) {
			return fmt.Errorf("b3[%d] is not finite", o)
		}
		for j := 0; j < V2H2Dim; j++ {
			if !isFinite(fw.W3[o][j]) {
				return fmt.Errorf("w3[%d][%d] is not finite", o, j)
			}
		}
	}
	return nil
}

func (fw FloatV2Weights) forward(in [V2InDim]int8, inScale float64) (h1 [V2H1Dim]float64, h2 [V2H2Dim]float64, out [V2OutDim]float64) {
	flags := fw.flags()
	useGELU := (flags & V2FlagGELULUT) != 0
	useResidual := (flags & V2FlagResidual) != 0
	invScale := 1.0 / inScale

	act := func(x float64) float64 {
		if useGELU {
			return geluF(x)
		}
		if x < 0 {
			return 0
		}
		return x
	}

	for h := 0; h < V2H1Dim; h++ {
		acc := fw.B1[h]
		for i := 0; i < V2InDim; i++ {
			acc += fw.W1[h][i] * (float64(in[i]) * invScale)
		}
		h1[h] = act(acc)
	}
	for j := 0; j < V2H2Dim; j++ {
		acc := fw.B2[j]
		for i := 0; i < V2H1Dim; i++ {
			acc += fw.W2[j][i] * h1[i]
		}
		v := act(acc)
		if useResidual {
			v += 0.5 * (h1[2*j] + h1[2*j+1])
		}
		h2[j] = v
	}
	for o := 0; o < V2OutDim; o++ {
		acc := fw.B3[o]
		for j := 0; j < V2H2Dim; j++ {
			acc += fw.W3[o][j] * h2[j]
		}
		out[o] = acc
	}
	return h1, h2, out
}

// LoadFloatV2WeightsJSON loads and validates an external FloatV2Weights JSON file.
func LoadFloatV2WeightsJSON(path string) (FloatV2Weights, error) {
	data, err := readFileBounded(path, MaxJSONBytes)
	if err != nil {
		return FloatV2Weights{}, fmt.Errorf("read float v2 weights %s: %w", path, err)
	}
	var fw FloatV2Weights
	if err := json.Unmarshal(data, &fw); err != nil {
		return FloatV2Weights{}, fmt.Errorf("decode float v2 weights %s: %w", path, err)
	}
	if err := fw.Validate(); err != nil {
		return FloatV2Weights{}, fmt.Errorf("validate float v2 weights %s: %w", path, err)
	}
	return fw, nil
}

// QuantizeV2 performs exact symmetric INT8 + power-of-2 shift quantization of externally
// trained FloatV2Weights (matching bpf/v2_core.h GELU LUT scale 32.0 and pooled residual skip).
func QuantizeV2(fw FloatV2Weights, calib []V2Sample) (QuantizeV2Report, error) {
	if err := fw.Validate(); err != nil {
		return QuantizeV2Report{}, err
	}
	inScale, err := fw.effectiveInputScale()
	if err != nil {
		return QuantizeV2Report{}, err
	}
	flags := fw.flags()
	useGELU := (flags & V2FlagGELULUT) != 0
	useResidual := (flags & V2FlagResidual) != 0

	maxW1, maxW2, maxW3 := 1e-6, 1e-6, 1e-6
	for h := 0; h < V2H1Dim; h++ {
		for i := 0; i < V2InDim; i++ {
			if a := math.Abs(fw.W1[h][i]); a > maxW1 {
				maxW1 = a
			}
		}
	}
	for j := 0; j < V2H2Dim; j++ {
		for i := 0; i < V2H1Dim; i++ {
			if a := math.Abs(fw.W2[j][i]); a > maxW2 {
				maxW2 = a
			}
		}
	}
	for o := 0; o < V2OutDim; o++ {
		for j := 0; j < V2H2Dim; j++ {
			if a := math.Abs(fw.W3[o][j]); a > maxW3 {
				maxW3 = a
			}
		}
	}

	maxH1, maxH2, maxY := 1e-6, 1e-6, 1e-6
	if len(calib) > 0 {
		for _, s := range calib {
			h1, h2, logits := fw.forward(s.Features, inScale)
			for h := 0; h < V2H1Dim; h++ {
				if a := math.Abs(h1[h]); a > maxH1 {
					maxH1 = a
				}
			}
			for j := 0; j < V2H2Dim; j++ {
				if a := math.Abs(h2[j]); a > maxH2 {
					maxH2 = a
				}
			}
			for o := 0; o < V2OutDim; o++ {
				if a := math.Abs(logits[o]); a > maxY {
					maxY = a
				}
			}
		}
	} else {
		// Analytical worst-case L1 activation upper bound when no calibration samples are provided.
		xMax := 127.0 / inScale
		for h := 0; h < V2H1Dim; h++ {
			row := math.Abs(fw.B1[h])
			for i := 0; i < V2InDim; i++ {
				row += math.Abs(fw.W1[h][i]) * xMax
			}
			if row > maxH1 {
				maxH1 = row
			}
		}
		for j := 0; j < V2H2Dim; j++ {
			row := math.Abs(fw.B2[j])
			for i := 0; i < V2H1Dim; i++ {
				row += math.Abs(fw.W2[j][i]) * maxH1
			}
			if useResidual {
				row += maxH1
			}
			if row > maxH2 {
				maxH2 = row
			}
		}
		for o := 0; o < V2OutDim; o++ {
			row := math.Abs(fw.B3[o])
			for j := 0; j < V2H2Dim; j++ {
				row += math.Abs(fw.W3[o][j]) * maxH2
			}
			if row > maxY {
				maxY = row
			}
		}
	}

	const sLUT = 32.0 // GELU LUT fixed scale: q_val = 32 * float_val
	sW1 := 120.0 / maxW1
	var shift1 uint32
	if useGELU {
		shift1 = clampShift(int(math.Round(math.Log2((sW1 * inScale) / sLUT))))
	} else {
		sH1Target := 96.0 / maxH1
		shift1 = clampShift(int(math.Ceil(math.Log2((sW1 * inScale) / sH1Target))))
	}
	sH1Eff := (sW1 * inScale) / float64(uint64(1)<<shift1)

	sW2 := 120.0 / maxW2
	var shift2 uint32
	if useGELU || useResidual {
		// Keep Layer 2 pre-residual scale aligned with sH1Eff so GELU LUT and pooled residual match.
		shift2 = clampShift(int(math.Round(math.Log2(sW2))))
	} else {
		sH2Target := 96.0 / maxH2
		shift2 = clampShift(int(math.Ceil(math.Log2((sW2 * sH1Eff) / sH2Target))))
	}
	sH2Eff := (sW2 * sH1Eff) / float64(uint64(1)<<shift2)

	sW3 := 120.0 / maxW3
	sYTarget := 96.0 / maxY
	shift3 := clampShift(int(math.Ceil(math.Log2((sW3 * sH2Eff) / sYTarget))))
	sYEff := (sW3 * sH2Eff) / float64(uint64(1)<<shift3)

	qm := V2Model{
		Shift1: shift1,
		Shift2: shift2,
		Shift3: shift3,
		Flags:  flags,
	}
	for h := 0; h < V2H1Dim; h++ {
		for i := 0; i < V2InDim; i++ {
			qm.W1[h][i] = int8(clampInt32(fw.W1[h][i]*sW1, -127, 127))
		}
		qm.B1[h] = clampInt32(fw.B1[h]*sW1*inScale, math.MinInt32/2, math.MaxInt32/2)
	}
	for j := 0; j < V2H2Dim; j++ {
		for i := 0; i < V2H1Dim; i++ {
			qm.W2[j][i] = int8(clampInt32(fw.W2[j][i]*sW2, -127, 127))
		}
		qm.B2[j] = clampInt32(fw.B2[j]*sW2*sH1Eff, math.MinInt32/2, math.MaxInt32/2)
	}
	for o := 0; o < V2OutDim; o++ {
		for j := 0; j < V2H2Dim; j++ {
			qm.W3[o][j] = int8(clampInt32(fw.W3[o][j]*sW3, -127, 127))
		}
		qm.B3[o] = clampInt32(fw.B3[o]*sW3*sH2Eff, math.MinInt32/2, math.MaxInt32/2)
	}

	// Calibrate shift3 directly from the actual quantized Layer-3 pre-shift accumulator
	// when calibration data is provided. In GELU/residual mode, float h1/h2 can exceed the
	// [-128,127] int8 range of the LUT/hidden layers; basing shift3 on unclipped float maxY
	// would over-shift output logits into a tiny band and crush XDP's integer Softmax confidence.
	luts := DefaultV2LUTs()
	if len(calib) > 0 {
		var maxRaw3 int64
		for _, s := range calib {
			var h1 [V2H1Dim]int8
			for h := 0; h < V2H1Dim; h++ {
				acc64 := int64(qm.B1[h])
				for i := 0; i < V2InDim; i++ {
					acc64 += int64(s.Features[i]) * int64(qm.W1[h][i])
				}
				h1[h] = v2Activate(clampS32(acc64)>>qm.Shift1, qm.Flags, luts)
			}
			var h2 [V2H2Dim]int8
			for j := 0; j < V2H2Dim; j++ {
				acc64 := int64(qm.B2[j])
				for i := 0; i < V2H1Dim; i++ {
					acc64 += int64(h1[i]) * int64(qm.W2[j][i])
				}
				act := int32(v2Activate(clampS32(acc64)>>qm.Shift2, qm.Flags, luts))
				if (qm.Flags & V2FlagResidual) != 0 {
					act += (int32(h1[2*j]) + int32(h1[2*j+1])) >> 1
				}
				h2[j] = v2ClampS8(act)
			}
			for o := 0; o < V2OutDim; o++ {
				acc64 := int64(qm.B3[o])
				for j := 0; j < V2H2Dim; j++ {
					acc64 += int64(h2[j]) * int64(qm.W3[o][j])
				}
				absAcc := int64(clampS32(acc64))
				if absAcc < 0 {
					absAcc = -absAcc
				}
				if absAcc > maxRaw3 {
					maxRaw3 = absAcc
				}
			}
		}
		if maxRaw3 > 0 {
			const targetOutPeak = 112.0
			var baseShift uint32
			if float64(maxRaw3) <= targetOutPeak {
				baseShift = 0
			} else {
				baseShift = clampShift(int(math.Ceil(math.Log2(float64(maxRaw3) / targetOutPeak))))
			}
			// Evaluate candidate shifts in [max(0, baseShift-2)..baseShift] so extreme tail
			// outliers on one class do not over-shift other classes into a low-confidence band,
			// while keeping winning logits below +127 saturation (preserving OP_WEIGHT_DELTA headroom).
			loShift := uint32(0)
			if baseShift > 2 {
				loShift = baseShift - 2
			}
			type candScore struct {
				shift  uint32
				ok     int
				satCnt int
			}
			scores := make([]candScore, 0, baseShift-loShift+1)
			bestOK := -1
			for cand := loShift; cand <= baseShift; cand++ {
				qm.Shift3 = cand
				okCnt, satCnt := 0, 0
				for _, s := range calib {
					ql, predQ, _ := qm.Forward(s.Features, luts)
					if int(predQ) == s.Label {
						okCnt++
					}
					if ql[predQ] >= 127 {
						satCnt++
					}
				}
				scores = append(scores, candScore{shift: cand, ok: okCnt, satCnt: satCnt})
				if okCnt > bestOK {
					bestOK = okCnt
				}
			}
			minOK := bestOK - len(calib)/1000 // allow <= 0.1% accuracy tolerance for wider Softmax margin
			maxSat := len(calib) / 50         // allow <= 2% tail saturation at +127
			chosen := baseShift
			for _, sc := range scores {
				if sc.ok >= minOK && sc.satCnt <= maxSat {
					chosen = sc.shift
					break
				}
			}
			qm.Shift3 = chosen
			sYEff = (sW3 * sH2Eff) / float64(uint64(1)<<qm.Shift3)
		}
	}

	if err := qm.Validate(); err != nil {
		return QuantizeV2Report{}, err
	}

	rep := QuantizeV2Report{
		Model:        qm,
		CalibSamples: len(calib),
	}
	if len(calib) > 0 {
		floatOK, quantOK, agree := 0, 0, 0
		for _, s := range calib {
			_, _, fl := fw.forward(s.Features, inScale)
			bestF := 0
			for o := 1; o < V2OutDim; o++ {
				if fl[o] > fl[bestF] {
					bestF = o
				}
			}
			ql, predQ, _ := qm.Forward(s.Features, luts)
			if bestF == s.Label {
				floatOK++
			}
			if int(predQ) == s.Label {
				quantOK++
			}
			if bestF == int(predQ) {
				agree++
			}
			if sYEff > 0 {
				for o := 0; o < V2OutDim; o++ {
					errAbs := math.Abs(fl[o] - float64(ql[o])/sYEff)
					if errAbs > rep.MaxAbsLogitErr {
						rep.MaxAbsLogitErr = errAbs
					}
				}
			}
		}
		invN := 1.0 / float64(len(calib))
		rep.FloatAccuracy = float64(floatOK) * invN
		rep.QuantAccuracy = float64(quantOK) * invN
		rep.Top1Agreement = float64(agree) * invN
	}
	return rep, nil
}
