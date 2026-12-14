package nn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func buildSeparableFloatCSV(dim, classes, perClass int, seed int64, names []string) []byte {
	rng := rand.New(rand.NewSource(seed))
	var buf bytes.Buffer
	buf.WriteString("# synthetic BYO float CSV dataset\n")
	for i := 0; i < dim; i++ {
		fmt.Fprintf(&buf, "f%d,", i)
	}
	buf.WriteString("label\n")

	block := dim / classes
	for c := 0; c < classes; c++ {
		for n := 0; n < perClass; n++ {
			for i := 0; i < dim; i++ {
				val := -250.0 + rng.NormFloat64()*35.0
				if i >= c*block && i < (c+1)*block {
					val = 600.0 + rng.NormFloat64()*35.0
				}
				fmt.Fprintf(&buf, "%.3f,", val)
			}
			if len(names) > c {
				buf.WriteString(names[c])
			} else {
				buf.WriteString(strconv.Itoa(c))
			}
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func TestBYODatasetFormatsScalersAndSplit(t *testing.T) {
	// 1. Float CSV with custom string labels -> auto scale picks maxabs -> trains >95%.
	names := []string{"alpha", "beta", "gamma", "delta"}
	csvRaw := buildSeparableFloatCSV(InDim, OutDim, 20, 42, names)
	samples, sc, err := ParseV1Dataset(csvRaw, "custom.csv", DatasetOptions{
		Labels: names,
	})
	if err != nil {
		t.Fatalf("ParseV1Dataset csv: %v", err)
	}
	if len(samples) != 80 || sc.Mode != ScaleMaxAbs || len(sc.Labels) != 4 {
		t.Fatalf("unexpected csv parse: n=%d mode=%s labels=%v", len(samples), sc.Mode, sc.Labels)
	}

	// Save & reload Scaler and verify deterministic TransformV1.
	scPath := filepath.Join(t.TempDir(), "scaler.json")
	if err := sc.SaveJSON(scPath); err != nil {
		t.Fatalf("SaveJSON scaler: %v", err)
	}
	sc2, err := LoadScalerJSON(scPath)
	if err != nil {
		t.Fatalf("LoadScalerJSON: %v", err)
	}
	rawVec := make([]float64, InDim)
	rawVec[0] = 600.0
	q1, err := sc.TransformV1(rawVec)
	if err != nil {
		t.Fatalf("TransformV1: %v", err)
	}
	q2, err := sc2.TransformV1(rawVec)
	if err != nil || q1 != q2 {
		t.Fatalf("reloaded scaler transform mismatch: %v vs %v (err=%v)", q1, q2, err)
	}

	// Verify minmax and zscore modes also parse cleanly.
	for _, mode := range []string{ScaleMinMax, ScaleZScore} {
		sMode, scMode, err := ParseV1Dataset(csvRaw, "custom.csv", DatasetOptions{Scale: mode, Labels: names})
		if err != nil || len(sMode) != 80 || scMode.Mode != mode {
			t.Fatalf("scale mode %s failed: n=%d mode=%s err=%v", mode, len(sMode), scMode.Mode, err)
		}
	}

	// Stratified split preserves exact class counts.
	tr, te, err := SplitV1Dataset(samples, 0.8, 7)
	if err != nil {
		t.Fatalf("SplitV1Dataset: %v", err)
	}
	if len(tr) != 64 || len(te) != 16 {
		t.Fatalf("expected 64/16 split, got %d/%d", len(tr), len(te))
	}

	rep, err := TrainOnDataset(7, 120, tr, te)
	if err != nil {
		t.Fatalf("TrainOnDataset: %v", err)
	}
	if rep.QuantAccuracy < 0.95 {
		t.Fatalf("expected >=95%% v1 BYO quantized accuracy, got %.2f%%", rep.QuantAccuracy*100)
	}

	// 2. JSONL (NDJSON) v2 dataset with pre-quantized int8 values -> ScaleAuto picks ScaleNone.
	syn := GenerateV2Dataset(101, 4)
	var jl bytes.Buffer
	for _, s := range syn {
		b, _ := json.Marshal(s)
		jl.Write(b)
		jl.WriteByte('\n')
	}
	v2Samples, v2Sc, err := ParseV2Dataset(jl.Bytes(), "stream.jsonl", DatasetOptions{})
	if err != nil {
		t.Fatalf("ParseV2Dataset jsonl: %v", err)
	}
	if len(v2Samples) != len(syn) || v2Sc.Mode != ScaleNone {
		t.Fatalf("expected ScaleNone for int8 jsonl, got n=%d mode=%s", len(v2Samples), v2Sc.Mode)
	}
	for i := range syn {
		if v2Samples[i] != syn[i] {
			t.Fatalf("jsonl round-trip mismatch at %d", i)
		}
	}

	// 3. JSON array v2 dataset with built-in string labels.
	type strRec struct {
		Features [V2InDim]int8 `json:"features"`
		Label    string        `json:"label"`
	}
	arr := make([]strRec, len(syn))
	for i, s := range syn {
		arr[i] = strRec{Features: s.Features, Label: V2ClassNames[s.Label]}
	}
	arrBytes, _ := json.Marshal(arr)
	parsedArr, _, err := ParseV2Dataset(arrBytes, "data.json", DatasetOptions{})
	if err != nil || len(parsedArr) != len(syn) {
		t.Fatalf("ParseV2Dataset json array with built-in names: err=%v n=%d", err, len(parsedArr))
	}
	for i := range syn {
		if parsedArr[i].Label != syn[i].Label {
			t.Fatalf("label index mismatch at %d: got %d want %d", i, parsedArr[i].Label, syn[i].Label)
		}
	}
}

func TestBYODatasetValidationErrors(t *testing.T) {
	if _, _, err := ParseV1Dataset([]byte(""), "empty.csv", DatasetOptions{}); err == nil {
		t.Fatalf("expected error on empty dataset")
	}
	if _, _, err := ParseV1Dataset([]byte("1,2,3,0\n"), "bad.csv", DatasetOptions{}); err == nil {
		t.Fatalf("expected error on wrong column count")
	}
	if _, _, err := ParseV1Dataset([]byte(`[{"features":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],"label":99}]`), "bad.json", DatasetOptions{}); err == nil {
		t.Fatalf("expected error on label out of range")
	}
	badCSV := strings.Repeat("NaN,", InDim) + "0\n"
	if _, _, err := ParseV1Dataset([]byte(badCSV), "nan.csv", DatasetOptions{}); err == nil {
		t.Fatalf("expected error on NaN feature")
	}
}

func TestQuantizeV1AndV2ExternalWeights(t *testing.T) {
	// V1 external float weights (with and without calibration samples).
	var fw1 FloatV1Weights
	for c := 0; c < OutDim; c++ {
		for k := 0; k < 4; k++ {
			fw1.W1[c][c*4+k] = 1.5
		}
		fw1.W2[c][c] = 2.0
	}
	calib1 := GenerateTelemetryDataset(55, 10)
	rep1, err := QuantizeV1(fw1, calib1)
	if err != nil {
		t.Fatalf("QuantizeV1(calib): %v", err)
	}
	if rep1.CalibSamples != len(calib1) || rep1.Top1Agreement < 0.90 {
		t.Fatalf("unexpected QuantizeV1 parity: %+v", rep1)
	}
	rep1NoCalib, err := QuantizeV1(fw1, nil)
	if err != nil || rep1NoCalib.CalibSamples != 0 {
		t.Fatalf("QuantizeV1(no calib) failed: %v", err)
	}

	// Reject NaN/Inf/negative InputScale.
	bad1 := fw1
	bad1.W1[0][0] = math.NaN()
	if _, err := QuantizeV1(bad1, nil); err == nil {
		t.Fatalf("expected NaN rejection in QuantizeV1")
	}

	// V2 external float weights: both default GELU+Residual AND explicit ReLU-only.
	var fw2 FloatV2Weights
	for c := 0; c < V2OutDim; c++ {
		for k := 0; k < 8; k++ {
			fw2.W1[c*4][c*8+k] = 0.8
			fw2.W1[c*4+1][c*8+k] = 0.8
		}
		fw2.W2[c*2][c*4] = 0.9
		fw2.W2[c*2][c*4+1] = 0.9
		fw2.W3[c][c*2] = 1.6
	}
	csvV2 := buildSeparableFloatCSV(V2InDim, V2OutDim, 8, 99, nil)
	calib2, _, err := ParseV2Dataset(csvV2, "v2.csv", DatasetOptions{})
	if err != nil {
		t.Fatalf("ParseV2Dataset: %v", err)
	}

	rep2, err := QuantizeV2(fw2, calib2)
	if err != nil {
		t.Fatalf("QuantizeV2(GELU+Res): %v", err)
	}
	if rep2.Model.Flags != (V2FlagGELULUT|V2FlagResidual) || rep2.Top1Agreement < 0.95 || rep2.QuantAccuracy < 0.95 {
		t.Fatalf("unexpected QuantizeV2(GELU+Res) parity: flags=0x%x agree=%.2f%% acc=%.2f%%",
			rep2.Model.Flags, rep2.Top1Agreement*100, rep2.QuantAccuracy*100)
	}

	fFalse := false
	fw2ReLU := fw2
	fw2ReLU.UseGELU = &fFalse
	fw2ReLU.UseResidual = &fFalse
	rep2ReLU, err := QuantizeV2(fw2ReLU, calib2)
	if err != nil {
		t.Fatalf("QuantizeV2(ReLU): %v", err)
	}
	if rep2ReLU.Model.Flags != 0 || rep2ReLU.Top1Agreement < 0.95 || rep2ReLU.QuantAccuracy < 0.95 {
		t.Fatalf("unexpected QuantizeV2(ReLU) parity: flags=0x%x agree=%.2f%% acc=%.2f%%",
			rep2ReLU.Model.Flags, rep2ReLU.Top1Agreement*100, rep2ReLU.QuantAccuracy*100)
	}

	// Also verify QuantizeV2 with nil calibration samples succeeds analytically.
	if _, err := QuantizeV2(fw2, nil); err != nil {
		t.Fatalf("QuantizeV2(no calib): %v", err)
	}
}

func FuzzParseV2Dataset(f *testing.F) {
	f.Add([]byte("[]"), "a.json")
	f.Add([]byte(`{"features":[0],"label":0}`), "a.jsonl")
	f.Add([]byte("# header\nf0,f1,label\n1,2,0\n"), "a.csv")
	f.Add(buildSeparableFloatCSV(V2InDim, V2OutDim, 1, 1, nil), "good.csv")
	f.Fuzz(func(t *testing.T, data []byte, hint string) {
		if len(data) > 65536 {
			return
		}
		_, _, _ = ParseV2Dataset(data, hint, DatasetOptions{})
	})
}
