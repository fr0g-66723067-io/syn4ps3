package nn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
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

	// Regression guard: when float activations exceed the int8 GELU LUT range, QuantizeV2
	// must calibrate shift3 from actual quantized Layer-3 accumulators so Softmax confidence
	// is not crushed by over-shifting.
	fwLarge := fw2
	for h := 0; h < V2H1Dim; h++ {
		for i := 0; i < V2InDim; i++ {
			fwLarge.W1[h][i] *= 8.0
		}
		fwLarge.B1[h] *= 8.0
	}
	for j := 0; j < V2H2Dim; j++ {
		for i := 0; i < V2H1Dim; i++ {
			fwLarge.W2[j][i] *= 4.0
		}
		fwLarge.B2[j] *= 4.0
	}
	repLarge, err := QuantizeV2(fwLarge, calib2)
	if err != nil {
		t.Fatalf("QuantizeV2(large float act): %v", err)
	}
	luts := DefaultV2LUTs()
	var maxConf uint8
	for _, s := range calib2 {
		_, _, conf := repLarge.Model.Forward(s.Features, luts)
		if conf > maxConf {
			maxConf = conf
		}
	}
	if maxConf < 180 {
		t.Fatalf("QuantizeV2 over-shifted output logits: shift3=%d maxConf=%d (want >=180)",
			repLarge.Model.Shift3, maxConf)
	}
}

func TestBYODatasetMaxBytesAndStreamingPaths(t *testing.T) {
	if MaxDatasetBytes < 1024*1024*1024 {
		t.Fatalf("expected MaxDatasetBytes >= 1 GiB, got %d", MaxDatasetBytes)
	}
	syn := GenerateV2Dataset(303, 6)
	var csvBuf bytes.Buffer
	for i := 0; i < V2InDim; i++ {
		fmt.Fprintf(&csvBuf, "f%d,", i)
	}
	csvBuf.WriteString("label\n")
	for _, s := range syn {
		for i := 0; i < V2InDim; i++ {
			fmt.Fprintf(&csvBuf, "%d,", s.Features[i])
		}
		fmt.Fprintf(&csvBuf, "%d\n", s.Label)
	}
	csvPath := filepath.Join(t.TempDir(), "v2_stream.csv")
	if err := os.WriteFile(csvPath, csvBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	fileSize := int64(csvBuf.Len())

	// Reject when file exceeds explicit MaxBytes.
	if _, _, err := LoadV2Dataset(csvPath, DatasetOptions{Scale: ScaleNone, MaxBytes: fileSize - 1}); err == nil {
		t.Fatalf("expected error when file size %d > MaxBytes %d", fileSize, fileSize-1)
	}
	// Accept exact size match with direct int8 ScaleNone fast path.
	direct, scDirect, err := LoadV2Dataset(csvPath, DatasetOptions{Scale: ScaleNone, MaxBytes: fileSize})
	if err != nil {
		t.Fatalf("LoadV2Dataset exact MaxBytes: %v", err)
	}
	if scDirect.Mode != ScaleNone || len(direct) != len(syn) {
		t.Fatalf("unexpected direct load: n=%d mode=%s", len(direct), scDirect.Mode)
	}
	// Accept with MaxBytes < 0 (unlimited) and verify parity with ScaleAuto.
	autoSamples, scAuto, err := LoadV2Dataset(csvPath, DatasetOptions{Scale: ScaleAuto, MaxBytes: -1})
	if err != nil {
		t.Fatalf("LoadV2Dataset unlimited: %v", err)
	}
	if scAuto.Mode != ScaleNone || len(autoSamples) != len(direct) {
		t.Fatalf("unexpected auto load: n=%d mode=%s", len(autoSamples), scAuto.Mode)
	}
	for i := range syn {
		if direct[i] != syn[i] || autoSamples[i] != syn[i] {
			t.Fatalf("row %d mismatch between direct/auto/source", i)
		}
	}
	// Verify pre-fitted Scaler direct path matches flat-float path.
	csvFloat := buildSeparableFloatCSV(InDim, OutDim, 8, 77, nil)
	floatPath := filepath.Join(t.TempDir(), "v1_float.csv")
	if err := os.WriteFile(floatPath, csvFloat, 0o644); err != nil {
		t.Fatal(err)
	}
	fittedSamples, fittedSc, err := LoadV1Dataset(floatPath, DatasetOptions{Scale: ScaleZScore})
	if err != nil {
		t.Fatalf("LoadV1Dataset zscore: %v", err)
	}
	prefitSamples, _, err := LoadV1Dataset(floatPath, DatasetOptions{Scaler: &fittedSc})
	if err != nil {
		t.Fatalf("LoadV1Dataset pre-fitted scaler: %v", err)
	}
	if len(prefitSamples) != len(fittedSamples) {
		t.Fatalf("length mismatch: %d vs %d", len(prefitSamples), len(fittedSamples))
	}
	for i := range fittedSamples {
		if prefitSamples[i] != fittedSamples[i] {
			t.Fatalf("pre-fitted direct path mismatch at %d", i)
		}
	}
}

func TestTrainV2ParallelChunkDeterminism(t *testing.T) {
	// 256 per class * 8 classes = 2048 samples -> exercises chunked parallel path.
	trainSet := GenerateV2Dataset(505, 256)
	testSet := GenerateV2Dataset(506, 16)

	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	rep1, err := TrainV2OnDataset(505, 6, trainSet, testSet)
	if err != nil {
		t.Fatalf("TrainV2OnDataset(GOMAXPROCS=1): %v", err)
	}
	runtime.GOMAXPROCS(4)
	rep4, err := TrainV2OnDataset(505, 6, trainSet, testSet)
	if err != nil {
		t.Fatalf("TrainV2OnDataset(GOMAXPROCS=4): %v", err)
	}
	if rep1.Model != rep4.Model {
		t.Fatalf("parallel chunked training diverged between GOMAXPROCS=1 and GOMAXPROCS=4")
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
