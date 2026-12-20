package nn

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"runtime"
	"sync"
	"sync/atomic"
)

const (
	V2InDim    = 64
	V2H1Dim    = 32
	V2H2Dim    = 16
	V2OutDim   = 8
	V2MaxShift = 24

	V2FlagGELULUT  uint32 = 0x01
	V2FlagResidual uint32 = 0x02
)

// V2ClassNames maps output classes 0..7 to network telemetry & attack classes.
var V2ClassNames = [V2OutDim]string{
	"benign_web",
	"burst_ddos",
	"port_scan",
	"exfil_tunnel",
	"dns_amp",
	"c2_beacon",
	"lateral_smb",
	"crypto_miner",
}

// V2Model defines the 3-layer residual fixed-point MLP (64 -> 32 -> 16 -> 8, 2,688 MACs)
// matching bpf/v2_core.h struct v2_model bit-for-bit.
type V2Model struct {
	W1     [V2H1Dim][V2InDim]int8  `json:"w1"`
	B1     [V2H1Dim]int32          `json:"b1"`
	W2     [V2H2Dim][V2H1Dim]int8  `json:"w2"`
	B2     [V2H2Dim]int32          `json:"b2"`
	W3     [V2OutDim][V2H2Dim]int8 `json:"w3"`
	B3     [V2OutDim]int32         `json:"b3"`
	Shift1 uint32                  `json:"shift1"`
	Shift2 uint32                  `json:"shift2"`
	Shift3 uint32                  `json:"shift3"`
	Flags  uint32                  `json:"flags"`
}

// V2LUTs mirrors bpf/v2_core.h struct v2_luts.
type V2LUTs struct {
	ActLUT [256]int8
	ExpLUT [256]uint16
}

// V2Sample is a labeled 64-feature int8 sample for the 8-class v2 classifier.
type V2Sample struct {
	Features [V2InDim]int8 `json:"features"`
	Label    int           `json:"label"`
}

// V2TrainReport summarizes offline training and INT8 quantization of the 3-layer v2 MLP.
type V2TrainReport struct {
	Model         V2Model    `json:"model"`
	TrainSamples  int        `json:"train_samples"`
	TestSamples   int        `json:"test_samples"`
	FloatAccuracy float64    `json:"float_accuracy"`
	QuantAccuracy float64    `json:"quant_accuracy"`
	EvalSubset    []V2Sample `json:"eval_subset"`
}

// DefaultV2LUTs builds the quantized GELU activation LUT and exp(-delta/16)*1024 Softmax LUT.
func DefaultV2LUTs() V2LUTs {
	var l V2LUTs
	for idx := 0; idx < 256; idx++ {
		x := float64(idx - 128)
		// Quantized GELU with scale 32.0: retains smooth negative tail and linear positive slope
		u := x / 32.0
		g := 0.5 * x * (1.0 + math.Erf(u/math.Sqrt2))
		l.ActLUT[idx] = int8(clampInt32(g, -128, 127))

		// Softmax exp LUT: delta = max_logit - logit in [0..255], temperature = 16.0
		e := math.Round(1024.0 * math.Exp(-float64(idx)/16.0))
		if e < 0 {
			e = 0
		} else if e > 65535 {
			e = 65535
		}
		l.ExpLUT[idx] = uint16(e)
	}
	return l
}

// Validate checks v2 quantization shift and model flag bounds.
func (m V2Model) Validate() error {
	if m.Shift1 > V2MaxShift || m.Shift2 > V2MaxShift || m.Shift3 > V2MaxShift {
		return fmt.Errorf("v2 shifts (%d,%d,%d) exceed max %d", m.Shift1, m.Shift2, m.Shift3, V2MaxShift)
	}
	if (m.Flags &^ (V2FlagGELULUT | V2FlagResidual)) != 0 {
		return fmt.Errorf("v2 unknown model flags 0x%x", m.Flags)
	}
	return nil
}

func v2ClampS8S64(v int64) int8 {
	if v < -128 {
		return -128
	}
	if v > 127 {
		return 127
	}
	return int8(v)
}

func v2ClampS8(v int32) int8 {
	if v < -128 {
		return -128
	}
	if v > 127 {
		return 127
	}
	return int8(v)
}

func v2Activate(v int32, flags uint32, luts V2LUTs) int8 {
	clamped := v2ClampS8(v)
	if (flags & V2FlagGELULUT) != 0 {
		return luts.ActLUT[uint8(int32(clamped)+128)]
	}
	if clamped < 0 {
		return 0
	}
	return clamped
}

// Forward executes the exact 3-layer residual LUT-activated MLP + integer Softmax
// implemented across tail-called stages in bpf/xdp_v2.c + bpf/v2_core.h.
func (m V2Model) Forward(input [V2InDim]int8, luts V2LUTs) (out [V2OutDim]int8, pred uint8, conf uint8) {
	sh1 := m.Shift1
	if sh1 > V2MaxShift {
		sh1 = V2MaxShift
	}
	sh2 := m.Shift2
	if sh2 > V2MaxShift {
		sh2 = V2MaxShift
	}
	sh3 := m.Shift3
	if sh3 > V2MaxShift {
		sh3 = V2MaxShift
	}

	var h1 [V2H1Dim]int8
	for h := 0; h < V2H1Dim; h++ {
		acc64 := int64(m.B1[h])
		for i := 0; i < V2InDim; i++ {
			acc64 += int64(input[i]) * int64(m.W1[h][i])
		}
		acc := clampS32(acc64) >> sh1
		h1[h] = v2Activate(acc, m.Flags, luts)
	}

	var h2 [V2H2Dim]int8
	for j := 0; j < V2H2Dim; j++ {
		acc64 := int64(m.B2[j])
		for i := 0; i < V2H1Dim; i++ {
			acc64 += int64(h1[i]) * int64(m.W2[j][i])
		}
		acc := clampS32(acc64) >> sh2
		act := int32(v2Activate(acc, m.Flags, luts))
		if (m.Flags & V2FlagResidual) != 0 {
			skip := (int32(h1[2*j]) + int32(h1[2*j+1])) >> 1
			act += skip
		}
		h2[j] = v2ClampS8(act)
	}

	var best uint8
	var bestVal int8 = -128
	for o := 0; o < V2OutDim; o++ {
		acc64 := int64(m.B3[o])
		for j := 0; j < V2H2Dim; j++ {
			acc64 += int64(h2[j]) * int64(m.W3[o][j])
		}
		acc := clampS32(acc64) >> sh3
		v := v2ClampS8(acc)
		out[o] = v
		if o == 0 || v > bestVal {
			bestVal = v
			best = uint8(o)
		}
	}

	num := uint32(luts.ExpLUT[0])
	if num == 0 {
		num = 1024
	}
	var denom uint32
	for o := 0; o < V2OutDim; o++ {
		delta := int32(bestVal) - int32(out[o])
		if delta < 0 {
			delta = 0
		} else if delta > 255 {
			delta = 255
		}
		denom += uint32(luts.ExpLUT[uint8(delta)])
	}
	if denom == 0 {
		conf = 255
	} else {
		c := (num * 255) / denom
		if c > 255 {
			c = 255
		}
		conf = uint8(c)
	}
	return out, best, conf
}

// GenerateV2Dataset produces an 8-class, 64-feature temporal telemetry dataset.
func GenerateV2Dataset(seed int64, perClass int) []V2Sample {
	if perClass <= 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(seed))
	var centroids [V2OutDim][V2InDim]float64

	// Structured 64-feature signatures across 8 distinct network classes:
	// [0..15]: rate/len/scan/proto summaries, [16..31]: packet length window,
	// [32..47]: IAT window, [48..63]: temporal gradients.
	for cls := 0; cls < V2OutDim; cls++ {
		for i := 0; i < V2InDim; i++ {
			phase := float64(cls+1) * 0.65
			block := i / 8
			switch {
			case cls == 0: // benign_web
				centroids[cls][i] = -25.0 + 18.0*math.Sin(float64(i)*0.25)
			case cls == 1: // burst_ddos
				if i < 16 || (i >= 32 && i < 48) {
					centroids[cls][i] = 75.0
				} else {
					centroids[cls][i] = -55.0
				}
			case cls == 2: // port_scan
				if i%2 == 0 {
					centroids[cls][i] = 70.0
				} else {
					centroids[cls][i] = -70.0
				}
			case cls == 3: // exfil_tunnel
				if block%2 == 1 {
					centroids[cls][i] = 65.0
				} else {
					centroids[cls][i] = -20.0
				}
			case cls == 4: // dns_amp
				if i >= 16 && i < 32 {
					centroids[cls][i] = 80.0
				} else {
					centroids[cls][i] = -40.0 * math.Cos(float64(i)*0.4)
				}
			case cls == 5: // c2_beacon
				if i%4 == 0 {
					centroids[cls][i] = 85.0
				} else {
					centroids[cls][i] = -35.0
				}
			case cls == 6: // lateral_smb
				centroids[cls][i] = 60.0 * math.Cos(float64(i)*0.3+phase)
			default: // crypto_miner
				centroids[cls][i] = -60.0 * math.Sin(float64(i)*0.2+phase)
			}
		}
	}

	samples := make([]V2Sample, 0, perClass*V2OutDim)
	for cls := 0; cls < V2OutDim; cls++ {
		for n := 0; n < perClass; n++ {
			var feat [V2InDim]int8
			for i := 0; i < V2InDim; i++ {
				v := centroids[cls][i] + rng.NormFloat64()*26.0
				if v < -120 {
					v = -120
				} else if v > 120 {
					v = 120
				}
				feat[i] = int8(math.Round(v))
			}
			samples = append(samples, V2Sample{Features: feat, Label: cls})
		}
	}

	rng.Shuffle(len(samples), func(i, j int) {
		samples[i], samples[j] = samples[j], samples[i]
	})
	return samples
}

type floatV2MLP struct {
	w1 [V2H1Dim][V2InDim]float64
	b1 [V2H1Dim]float64
	w2 [V2H2Dim][V2H1Dim]float64
	b2 [V2H2Dim]float64
	w3 [V2OutDim][V2H2Dim]float64
	b3 [V2OutDim]float64
}

func geluF(x float64) float64 {
	return 0.5 * x * (1.0 + math.Erf(x/math.Sqrt2))
}

func geluDerivF(x float64) float64 {
	cdf := 0.5 * (1.0 + math.Erf(x/math.Sqrt2))
	pdf := math.Exp(-0.5*x*x) / math.Sqrt(2.0*math.Pi)
	return cdf + x*pdf
}

func (f *floatV2MLP) forward(in [V2InDim]int8) (z1, h1 [V2H1Dim]float64, z2, h2 [V2H2Dim]float64, out [V2OutDim]float64) {
	for h := 0; h < V2H1Dim; h++ {
		acc := f.b1[h]
		for i := 0; i < V2InDim; i++ {
			acc += f.w1[h][i] * (float64(in[i]) / 127.0)
		}
		z1[h] = acc
		h1[h] = geluF(acc)
	}
	for j := 0; j < V2H2Dim; j++ {
		acc := f.b2[j]
		for i := 0; i < V2H1Dim; i++ {
			acc += f.w2[j][i] * h1[i]
		}
		z2[j] = acc
		skip := 0.5 * (h1[2*j] + h1[2*j+1])
		h2[j] = geluF(acc) + skip
	}
	for o := 0; o < V2OutDim; o++ {
		acc := f.b3[o]
		for j := 0; j < V2H2Dim; j++ {
			acc += f.w3[o][j] * h2[j]
		}
		out[o] = acc
	}
	return z1, h1, z2, h2, out
}

func softmaxV2(logits [V2OutDim]float64) [V2OutDim]float64 {
	maxV := logits[0]
	for i := 1; i < V2OutDim; i++ {
		if logits[i] > maxV {
			maxV = logits[i]
		}
	}
	var exps [V2OutDim]float64
	sum := 0.0
	for i := 0; i < V2OutDim; i++ {
		exps[i] = math.Exp(logits[i] - maxV)
		sum += exps[i]
	}
	for i := 0; i < V2OutDim; i++ {
		exps[i] /= sum
	}
	return exps
}

type v2Grads struct {
	gw1 [V2H1Dim][V2InDim]float64
	gb1 [V2H1Dim]float64
	gw2 [V2H2Dim][V2H1Dim]float64
	gb2 [V2H2Dim]float64
	gw3 [V2OutDim][V2H2Dim]float64
	gb3 [V2OutDim]float64
}

func (g *v2Grads) add(other *v2Grads) {
	for h := 0; h < V2H1Dim; h++ {
		g.gb1[h] += other.gb1[h]
		for i := 0; i < V2InDim; i++ {
			g.gw1[h][i] += other.gw1[h][i]
		}
	}
	for j := 0; j < V2H2Dim; j++ {
		g.gb2[j] += other.gb2[j]
		for i := 0; i < V2H1Dim; i++ {
			g.gw2[j][i] += other.gw2[j][i]
		}
	}
	for o := 0; o < V2OutDim; o++ {
		g.gb3[o] += other.gb3[o]
		for j := 0; j < V2H2Dim; j++ {
			g.gw3[o][j] += other.gw3[o][j]
		}
	}
}

func accumulateV2Grads(fm *floatV2MLP, batch []V2Sample) v2Grads {
	const inv127 = 1.0 / 127.0
	const invSqrt2 = 1.0 / math.Sqrt2
	invSqrt2Pi := 1.0 / math.Sqrt(2.0*math.Pi)

	var g v2Grads
	var xIn [V2InDim]float64
	var z1, cdf1, h1 [V2H1Dim]float64
	var z2, cdf2, h2 [V2H2Dim]float64
	var logits [V2OutDim]float64
	var dOut [V2OutDim]float64
	var dH2, dZ2 [V2H2Dim]float64

	for idx := range batch {
		s := &batch[idx]
		for i := 0; i < V2InDim; i++ {
			xIn[i] = float64(s.Features[i]) * inv127
		}
		for h := 0; h < V2H1Dim; h++ {
			acc := fm.b1[h]
			w := &fm.w1[h]
			for i := 0; i < V2InDim; i++ {
				acc += w[i] * xIn[i]
			}
			z1[h] = acc
			cdf := 0.5 * (1.0 + math.Erf(acc*invSqrt2))
			cdf1[h] = cdf
			h1[h] = acc * cdf
		}
		for j := 0; j < V2H2Dim; j++ {
			acc := fm.b2[j]
			w := &fm.w2[j]
			for i := 0; i < V2H1Dim; i++ {
				acc += w[i] * h1[i]
			}
			z2[j] = acc
			cdf := 0.5 * (1.0 + math.Erf(acc*invSqrt2))
			cdf2[j] = cdf
			h2[j] = acc*cdf + 0.5*(h1[2*j]+h1[2*j+1])
		}
		for o := 0; o < V2OutDim; o++ {
			acc := fm.b3[o]
			w := &fm.w3[o]
			for j := 0; j < V2H2Dim; j++ {
				acc += w[j] * h2[j]
			}
			logits[o] = acc
		}

		probs := softmaxV2(logits)
		for o := 0; o < V2OutDim; o++ {
			do := probs[o]
			if o == s.Label {
				do -= 1.0
			}
			dOut[o] = do
			g.gb3[o] += do
			gw := &g.gw3[o]
			for j := 0; j < V2H2Dim; j++ {
				gw[j] += do * h2[j]
			}
		}

		for j := 0; j < V2H2Dim; j++ {
			dh := 0.0
			for o := 0; o < V2OutDim; o++ {
				dh += dOut[o] * fm.w3[o][j]
			}
			dH2[j] = dh
			z := z2[j]
			dz := dh * (cdf2[j] + z*math.Exp(-0.5*z*z)*invSqrt2Pi)
			dZ2[j] = dz
			g.gb2[j] += dz
			gw := &g.gw2[j]
			for i := 0; i < V2H1Dim; i++ {
				gw[i] += dz * h1[i]
			}
		}

		for i := 0; i < V2H1Dim; i++ {
			dh1 := 0.5 * dH2[i/2] // gradient through pooled residual skip
			for j := 0; j < V2H2Dim; j++ {
				dh1 += dZ2[j] * fm.w2[j][i]
			}
			z := z1[i]
			dz1 := dh1 * (cdf1[i] + z*math.Exp(-0.5*z*z)*invSqrt2Pi)
			g.gb1[i] += dz1
			gw := &g.gw1[i]
			for k := 0; k < V2InDim; k++ {
				gw[k] += dz1 * xIn[k]
			}
		}
	}
	return g
}

// TrainV2AndQuantize trains the 3-layer residual GELU MLP (64->32->16->8) and
// quantizes it with exact power-of-2 scales aligned with the GELU LUT scale (32.0).
func TrainV2AndQuantize(seed int64, epochs int) (V2TrainReport, error) {
	if epochs <= 0 {
		epochs = 200
	}
	trainSet := GenerateV2Dataset(seed, 100)
	testSet := GenerateV2Dataset(seed+1, 25)
	return trainV2OnDataset(seed, epochs, trainSet, testSet)
}

// TrainV2OnDataset trains a 3-layer residual GELU MLP (64->32->16->8) on caller-supplied
// labeled samples and quantizes it with exact power-of-2 scales aligned with the GELU LUT.
func TrainV2OnDataset(seed int64, epochs int, trainSet, testSet []V2Sample) (V2TrainReport, error) {
	return trainV2OnDataset(seed, epochs, trainSet, testSet)
}

func trainV2OnDataset(seed int64, epochs int, trainSet, testSet []V2Sample) (V2TrainReport, error) {
	if len(trainSet) == 0 {
		return V2TrainReport{}, fmt.Errorf("trainSet must contain at least 1 sample")
	}
	for i, s := range trainSet {
		if s.Label < 0 || s.Label >= V2OutDim {
			return V2TrainReport{}, fmt.Errorf("trainSet[%d] label %d out of range [0..%d]", i, s.Label, V2OutDim-1)
		}
	}
	for i, s := range testSet {
		if s.Label < 0 || s.Label >= V2OutDim {
			return V2TrainReport{}, fmt.Errorf("testSet[%d] label %d out of range [0..%d]", i, s.Label, V2OutDim-1)
		}
	}
	if epochs <= 0 {
		epochs = 200
	}
	evalSet := testSet
	if len(evalSet) == 0 {
		evalSet = trainSet
	}

	rng := rand.New(rand.NewSource(seed + 99))
	var fm floatV2MLP
	s1Init := math.Sqrt(2.0 / float64(V2InDim))
	for h := 0; h < V2H1Dim; h++ {
		for i := 0; i < V2InDim; i++ {
			fm.w1[h][i] = rng.NormFloat64() * s1Init
		}
	}
	s2Init := math.Sqrt(2.0 / float64(V2H1Dim))
	for j := 0; j < V2H2Dim; j++ {
		for i := 0; i < V2H1Dim; i++ {
			fm.w2[j][i] = rng.NormFloat64() * s2Init
		}
	}
	s3Init := math.Sqrt(2.0 / float64(V2H2Dim))
	for o := 0; o < V2OutDim; o++ {
		for j := 0; j < V2H2Dim; j++ {
			fm.w3[o][j] = rng.NormFloat64() * s3Init
		}
	}

	const lr = 0.20
	const l2 = 1e-4
	const chunkSize = 1024

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	numChunks := (len(trainSet) + chunkSize - 1) / chunkSize
	var chunkGrads []v2Grads
	if len(trainSet) >= 2*chunkSize {
		chunkGrads = make([]v2Grads, numChunks)
		if workers > numChunks {
			workers = numChunks
		}
	}

	for ep := 0; ep < epochs; ep++ {
		var g v2Grads
		if len(chunkGrads) > 0 {
			if workers > 1 {
				var nextChunk atomic.Int64
				var wg sync.WaitGroup
				wg.Add(workers)
				for w := 0; w < workers; w++ {
					go func() {
						defer wg.Done()
						for {
							c := int(nextChunk.Add(1) - 1)
							if c >= numChunks {
								return
							}
							lo := c * chunkSize
							hi := lo + chunkSize
							if hi > len(trainSet) {
								hi = len(trainSet)
							}
							chunkGrads[c] = accumulateV2Grads(&fm, trainSet[lo:hi])
						}
					}()
				}
				wg.Wait()
			} else {
				for c := 0; c < numChunks; c++ {
					lo := c * chunkSize
					hi := lo + chunkSize
					if hi > len(trainSet) {
						hi = len(trainSet)
					}
					chunkGrads[c] = accumulateV2Grads(&fm, trainSet[lo:hi])
				}
			}
			// Reduce in strict chunk index order so training is bit-exact across CPU counts.
			for c := 0; c < numChunks; c++ {
				g.add(&chunkGrads[c])
			}
		} else {
			g = accumulateV2Grads(&fm, trainSet)
		}

		invN := 1.0 / float64(len(trainSet))
		for h := 0; h < V2H1Dim; h++ {
			fm.b1[h] -= lr * g.gb1[h] * invN
			for i := 0; i < V2InDim; i++ {
				fm.w1[h][i] -= lr * (g.gw1[h][i]*invN + l2*fm.w1[h][i])
			}
		}
		for j := 0; j < V2H2Dim; j++ {
			fm.b2[j] -= lr * g.gb2[j] * invN
			for i := 0; i < V2H1Dim; i++ {
				fm.w2[j][i] -= lr * (g.gw2[j][i]*invN + l2*fm.w2[j][i])
			}
		}
		for o := 0; o < V2OutDim; o++ {
			fm.b3[o] -= lr * g.gb3[o] * invN
			for j := 0; j < V2H2Dim; j++ {
				fm.w3[o][j] -= lr * (g.gw3[o][j]*invN + l2*fm.w3[o][j])
			}
		}
	}

	qRep, err := QuantizeV2(FloatV2Weights{
		W1:         fm.w1,
		B1:         fm.b1,
		W2:         fm.w2,
		B2:         fm.b2,
		W3:         fm.w3,
		B3:         fm.b3,
		InputScale: 127.0,
	}, trainSet)
	if err != nil {
		return V2TrainReport{}, err
	}
	qm := qRep.Model

	luts := DefaultV2LUTs()
	floatOK := 0
	quantOK := 0
	for _, s := range evalSet {
		_, _, _, _, fl := fm.forward(s.Features)
		bestF := 0
		for o := 1; o < V2OutDim; o++ {
			if fl[o] > fl[bestF] {
				bestF = o
			}
		}
		if bestF == s.Label {
			floatOK++
		}
		_, predQ, _ := qm.Forward(s.Features, luts)
		if int(predQ) == s.Label {
			quantOK++
		}
	}

	// Balanced 16-sample eval subset (up to 2 per class across all 8 classes)
	evalSubset := make([]V2Sample, 0, 16)
	counts := [V2OutDim]int{}
	for _, s := range evalSet {
		if counts[s.Label] < 2 {
			evalSubset = append(evalSubset, s)
			counts[s.Label]++
		}
	}

	return V2TrainReport{
		Model:         qm,
		TrainSamples:  len(trainSet),
		TestSamples:   len(evalSet),
		FloatAccuracy: float64(floatOK) / float64(len(evalSet)),
		QuantAccuracy: float64(quantOK) / float64(len(evalSet)),
		EvalSubset:    evalSubset,
	}, nil
}

// SaveJSON atomically writes a quantized V2Model as formatted JSON.
func (m V2Model) SaveJSON(path string) error {
	if err := m.Validate(); err != nil {
		return fmt.Errorf("validate v2 model: %w", err)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("encode v2 model: %w", err)
	}
	if err := writeFileAtomic(path, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write v2 model %s: %w", path, err)
	}
	return nil
}

// LoadV2JSON reads and validates a quantized V2Model from a JSON file.
func LoadV2JSON(path string) (V2Model, error) {
	data, err := readFileBounded(path, MaxJSONBytes)
	if err != nil {
		return V2Model{}, fmt.Errorf("read v2 model %s: %w", path, err)
	}
	var m V2Model
	if err := json.Unmarshal(data, &m); err != nil {
		return V2Model{}, fmt.Errorf("decode v2 model %s: %w", path, err)
	}
	if err := m.Validate(); err != nil {
		return V2Model{}, fmt.Errorf("validate v2 model %s: %w", path, err)
	}
	return m, nil
}

// SaveV2SamplesJSON atomically writes labeled v2 evaluation samples as JSON.
func SaveV2SamplesJSON(path string, samples []V2Sample) error {
	data, err := json.MarshalIndent(samples, "", "  ")
	if err != nil {
		return fmt.Errorf("encode v2 samples: %w", err)
	}
	if err := writeFileAtomic(path, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write v2 samples %s: %w", path, err)
	}
	return nil
}

// LoadV2SamplesJSON reads and validates labeled v2 evaluation samples from JSON.
func LoadV2SamplesJSON(path string) ([]V2Sample, error) {
	data, err := readFileBounded(path, MaxJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("read v2 samples %s: %w", path, err)
	}
	var samples []V2Sample
	if err := json.Unmarshal(data, &samples); err != nil {
		return nil, fmt.Errorf("decode v2 samples %s: %w", path, err)
	}
	for i, s := range samples {
		if s.Label < 0 || s.Label >= V2OutDim {
			return nil, fmt.Errorf("v2 sample[%d] label %d out of range [0..%d]", i, s.Label, V2OutDim-1)
		}
	}
	return samples, nil
}
