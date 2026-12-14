package nn

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
)

// ClassNames maps output neuron index 0..3 to network telemetry traffic classes.
var ClassNames = [OutDim]string{
	"benign_web",
	"burst_ddos",
	"port_scan",
	"exfil_tunnel",
}

// Sample is a labeled 16-feature int8 telemetry vector for training/evaluation.
type Sample struct {
	Features [InDim]int8 `json:"features"`
	Label    int         `json:"label"`
}

// TrainReport captures offline training and post-training quantization metrics.
type TrainReport struct {
	Model         Model    `json:"model"`
	TrainSamples  int      `json:"train_samples"`
	TestSamples   int      `json:"test_samples"`
	FloatAccuracy float64  `json:"float_accuracy"`
	QuantAccuracy float64  `json:"quant_accuracy"`
	EvalSubset    []Sample `json:"eval_subset"`
}

// Argmax returns the index (0..3) of the maximum logit.
func Argmax(logits [OutDim]int8) int {
	best := 0
	for i := 1; i < OutDim; i++ {
		if logits[i] > logits[best] {
			best = i
		}
	}
	return best
}

// GenerateTelemetryDataset builds a deterministic synthetic 4-class network telemetry
// dataset with overlapping noise across 16 signed int8 features.
func GenerateTelemetryDataset(seed int64, perClass int) []Sample {
	if perClass <= 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(seed))

	// Distinct per-class telemetry signatures across 16 normalized features:
	// [0..3]: pkt/byte rates, [4..7]: SYN/RST/flag ratios,
	// [8..11]: outbound/inbound asymmetry, [12..15]: entropy & cadence metrics.
	centroids := [OutDim][InDim]float64{
		// benign_web: balanced traffic, low RST, moderate entropy
		{-20, -15, -10, -20, -40, -50, 20, 15, 0, -5, 5, 0, -15, -10, 20, 25},
		// burst_ddos: extreme ingress packet/SYN spikes
		{85, 90, 80, 75, 85, 40, -60, -50, -70, -65, -60, -50, 30, 20, -40, -35},
		// port_scan: high SYN/RST probe entropy, small packets, low volume
		{-30, -45, 50, -35, 75, 85, -70, 60, 10, -10, 15, -15, 80, 85, -60, 55},
		// exfil_tunnel: sustained high outbound asymmetry + periodic cadence
		{20, 30, -20, 25, -30, -40, 45, 35, 85, 90, 80, 75, 40, -30, 75, 80},
	}

	samples := make([]Sample, 0, perClass*OutDim)
	for cls := 0; cls < OutDim; cls++ {
		for n := 0; n < perClass; n++ {
			var feat [InDim]int8
			for i := 0; i < InDim; i++ {
				// Approximate Gaussian noise (mean 0, stddev ~22)
				v := centroids[cls][i] + rng.NormFloat64()*22.0
				if v < -120 {
					v = -120
				} else if v > 120 {
					v = 120
				}
				feat[i] = int8(math.Round(v))
			}
			samples = append(samples, Sample{Features: feat, Label: cls})
		}
	}

	rng.Shuffle(len(samples), func(i, j int) {
		samples[i], samples[j] = samples[j], samples[i]
	})
	return samples
}

type floatMLP struct {
	w1 [HidDim][InDim]float64
	b1 [HidDim]float64
	w2 [OutDim][HidDim]float64
	b2 [OutDim]float64
}

func (f *floatMLP) forward(in [InDim]int8) (h [HidDim]float64, out [OutDim]float64) {
	for j := 0; j < HidDim; j++ {
		acc := f.b1[j]
		for i := 0; i < InDim; i++ {
			acc += f.w1[j][i] * (float64(in[i]) / 127.0)
		}
		if acc < 0 {
			acc = 0
		}
		h[j] = acc
	}
	for o := 0; o < OutDim; o++ {
		acc := f.b2[o]
		for j := 0; j < HidDim; j++ {
			acc += f.w2[o][j] * h[j]
		}
		out[o] = acc
	}
	return h, out
}

func softmax(logits [OutDim]float64) [OutDim]float64 {
	maxV := logits[0]
	for i := 1; i < OutDim; i++ {
		if logits[i] > maxV {
			maxV = logits[i]
		}
	}
	var exps [OutDim]float64
	sum := 0.0
	for i := 0; i < OutDim; i++ {
		exps[i] = math.Exp(logits[i] - maxV)
		sum += exps[i]
	}
	for i := 0; i < OutDim; i++ {
		exps[i] /= sum
	}
	return exps
}

func clampInt32(v float64, lo, hi int32) int32 {
	r := math.Round(v)
	if r < float64(lo) {
		return lo
	}
	if r > float64(hi) {
		return hi
	}
	return int32(r)
}

func clampShift(s int) uint32 {
	if s < 0 {
		return 0
	}
	if s > MaxShift {
		return MaxShift
	}
	return uint32(s)
}

// TrainAndQuantize trains a float64 16->8->4 MLP on the built-in telemetry dataset and performs
// power-of-2 symmetric post-training quantization to produce an XDP-ready int8/int32 Model.
func TrainAndQuantize(seed int64, epochs int) (TrainReport, error) {
	trainSet := GenerateTelemetryDataset(seed, 200)
	testSet := GenerateTelemetryDataset(seed+1, 50)
	return TrainOnDataset(seed, epochs, trainSet, testSet)
}

// TrainOnDataset trains a float64 16->8->4 ReLU MLP on caller-supplied labeled samples
// and performs exact symmetric INT8 + power-of-2 shift quantization for v1 XDP.
func TrainOnDataset(seed int64, epochs int, trainSet, testSet []Sample) (TrainReport, error) {
	if len(trainSet) == 0 {
		return TrainReport{}, fmt.Errorf("trainSet must contain at least 1 sample")
	}
	for i, s := range trainSet {
		if s.Label < 0 || s.Label >= OutDim {
			return TrainReport{}, fmt.Errorf("trainSet[%d] label %d out of range [0..%d]", i, s.Label, OutDim-1)
		}
	}
	for i, s := range testSet {
		if s.Label < 0 || s.Label >= OutDim {
			return TrainReport{}, fmt.Errorf("testSet[%d] label %d out of range [0..%d]", i, s.Label, OutDim-1)
		}
	}
	if epochs <= 0 {
		epochs = 250
	}
	evalSet := testSet
	if len(evalSet) == 0 {
		evalSet = trainSet
	}

	rng := rand.New(rand.NewSource(seed + 42))
	var fm floatMLP
	scale1 := math.Sqrt(2.0 / float64(InDim))
	for h := 0; h < HidDim; h++ {
		for i := 0; i < InDim; i++ {
			fm.w1[h][i] = rng.NormFloat64() * scale1
		}
	}
	scale2 := math.Sqrt(2.0 / float64(HidDim))
	for o := 0; o < OutDim; o++ {
		for h := 0; h < HidDim; h++ {
			fm.w2[o][h] = rng.NormFloat64() * scale2
		}
	}

	const lr = 0.25
	const l2 = 1e-4

	for ep := 0; ep < epochs; ep++ {
		var gw1 [HidDim][InDim]float64
		var gb1 [HidDim]float64
		var gw2 [OutDim][HidDim]float64
		var gb2 [OutDim]float64

		for _, s := range trainSet {
			h, logits := fm.forward(s.Features)
			probs := softmax(logits)

			var dOut [OutDim]float64
			for o := 0; o < OutDim; o++ {
				dOut[o] = probs[o]
				if o == s.Label {
					dOut[o] -= 1.0
				}
				gb2[o] += dOut[o]
				for j := 0; j < HidDim; j++ {
					gw2[o][j] += dOut[o] * h[j]
				}
			}

			for j := 0; j < HidDim; j++ {
				if h[j] <= 0 {
					continue
				}
				dh := 0.0
				for o := 0; o < OutDim; o++ {
					dh += dOut[o] * fm.w2[o][j]
				}
				gb1[j] += dh
				for i := 0; i < InDim; i++ {
					gw1[j][i] += dh * (float64(s.Features[i]) / 127.0)
				}
			}
		}

		invN := 1.0 / float64(len(trainSet))
		for j := 0; j < HidDim; j++ {
			fm.b1[j] -= lr * gb1[j] * invN
			for i := 0; i < InDim; i++ {
				fm.w1[j][i] -= lr * (gw1[j][i]*invN + l2*fm.w1[j][i])
			}
		}
		for o := 0; o < OutDim; o++ {
			fm.b2[o] -= lr * gb2[o] * invN
			for j := 0; j < HidDim; j++ {
				fm.w2[o][j] -= lr * (gw2[o][j]*invN + l2*fm.w2[o][j])
			}
		}
	}

	qRep, err := QuantizeV1(FloatV1Weights{
		W1:         fm.w1,
		B1:         fm.b1,
		W2:         fm.w2,
		B2:         fm.b2,
		InputScale: 127.0,
	}, trainSet)
	if err != nil {
		return TrainReport{}, err
	}
	qm := qRep.Model

	floatCorrect := 0
	quantCorrect := 0
	for _, s := range evalSet {
		_, fl := fm.forward(s.Features)
		bestF := 0
		for o := 1; o < OutDim; o++ {
			if fl[o] > fl[bestF] {
				bestF = o
			}
		}
		if bestF == s.Label {
			floatCorrect++
		}
		if Argmax(qm.Forward(s.Features)) == s.Label {
			quantCorrect++
		}
	}

	// Keep a balanced 16-sample evaluation subset (up to 4 per class) for E2E verification.
	evalSubset := make([]Sample, 0, 16)
	counts := [OutDim]int{}
	for _, s := range evalSet {
		if counts[s.Label] < 4 {
			evalSubset = append(evalSubset, s)
			counts[s.Label]++
		}
	}

	return TrainReport{
		Model:         qm,
		TrainSamples:  len(trainSet),
		TestSamples:   len(evalSet),
		FloatAccuracy: float64(floatCorrect) / float64(len(evalSet)),
		QuantAccuracy: float64(quantCorrect) / float64(len(evalSet)),
		EvalSubset:    evalSubset,
	}, nil
}

// SaveJSON atomically writes a quantized Model as formatted JSON.
func (m Model) SaveJSON(path string) error {
	if err := m.Validate(); err != nil {
		return fmt.Errorf("validate model: %w", err)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("encode model: %w", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(path, data, 0o644); err != nil {
		return fmt.Errorf("write model %s: %w", path, err)
	}
	return nil
}

// SaveSamplesJSON atomically writes labeled evaluation samples as JSON.
func SaveSamplesJSON(path string, samples []Sample) error {
	data, err := json.MarshalIndent(samples, "", "  ")
	if err != nil {
		return fmt.Errorf("encode samples: %w", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(path, data, 0o644); err != nil {
		return fmt.Errorf("write samples %s: %w", path, err)
	}
	return nil
}

// LoadSamplesJSON reads and validates labeled evaluation samples from JSON.
func LoadSamplesJSON(path string) ([]Sample, error) {
	data, err := readFileBounded(path, MaxJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("read samples %s: %w", path, err)
	}
	var samples []Sample
	if err := json.Unmarshal(data, &samples); err != nil {
		return nil, fmt.Errorf("decode samples %s: %w", path, err)
	}
	for i, s := range samples {
		if s.Label < 0 || s.Label >= OutDim {
			return nil, fmt.Errorf("sample[%d] label %d out of range [0..%d]", i, s.Label, OutDim-1)
		}
	}
	return samples, nil
}
