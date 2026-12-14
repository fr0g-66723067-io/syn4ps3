package nn

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxDatasetBytes caps BYO dataset file reads (64 MiB).
	MaxDatasetBytes int64 = 64 * 1024 * 1024

	DatasetFormatAuto  = "auto"
	DatasetFormatJSON  = "json"
	DatasetFormatJSONL = "jsonl"
	DatasetFormatCSV   = "csv"

	ScaleAuto   = "auto"
	ScaleNone   = "none"
	ScaleMaxAbs = "maxabs"
	ScaleMinMax = "minmax"
	ScaleZScore = "zscore"
)

// DatasetOptions controls BYO dataset parsing, feature scaling, and label resolution.
type DatasetOptions struct {
	// Format selects "auto" (default), "json", "jsonl" (or "ndjson"), or "csv".
	Format string
	// Scale selects "auto" (default), "none", "maxabs", "minmax", or "zscore".
	// In "auto" mode, datasets whose features are already integers in [-128..127]
	// keep identity scaling ("none"); otherwise per-feature "maxabs" scaling is fitted.
	Scale string
	// Labels optionally pins string-label -> class-index mapping (index 0..OutDim-1).
	Labels []string
	// Scaler optionally supplies a pre-fitted Scaler (e.g. from training) instead of fitting one.
	Scaler *Scaler
}

// Scaler stores deterministic per-feature normalization parameters mapping raw float64
// features into XDP-compatible signed int8 values in [-128..127].
type Scaler struct {
	Mode   string    `json:"mode"`
	Dim    int       `json:"dim"`
	Center []float64 `json:"center"`
	Scale  []float64 `json:"scale"`
	Labels []string  `json:"labels,omitempty"`
}

// Validate checks internal scaler consistency and rejects non-finite or zero scales.
func (sc Scaler) Validate() error {
	switch sc.Mode {
	case ScaleNone, ScaleMaxAbs, ScaleMinMax, ScaleZScore:
	default:
		return fmt.Errorf("unsupported scaler mode %q", sc.Mode)
	}
	if sc.Dim <= 0 {
		return fmt.Errorf("invalid scaler dim %d", sc.Dim)
	}
	if len(sc.Center) != sc.Dim || len(sc.Scale) != sc.Dim {
		return fmt.Errorf("scaler parameter length mismatch: dim=%d center=%d scale=%d", sc.Dim, len(sc.Center), len(sc.Scale))
	}
	for i := 0; i < sc.Dim; i++ {
		if math.IsNaN(sc.Center[i]) || math.IsInf(sc.Center[i], 0) {
			return fmt.Errorf("scaler center[%d] is not finite", i)
		}
		if math.IsNaN(sc.Scale[i]) || math.IsInf(sc.Scale[i], 0) || sc.Scale[i] <= 0 {
			return fmt.Errorf("scaler scale[%d]=%v must be finite and > 0", i, sc.Scale[i])
		}
	}
	return nil
}

// Transform normalizes one raw feature vector to int8 values in [-128..127].
func (sc Scaler) Transform(raw []float64) ([]int8, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	if len(raw) != sc.Dim {
		return nil, fmt.Errorf("feature dimension mismatch: got %d, want %d", len(raw), sc.Dim)
	}
	out := make([]int8, sc.Dim)
	for i, v := range raw {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("feature[%d] is not finite", i)
		}
		var q float64
		if sc.Mode == ScaleNone {
			q = v
		} else {
			q = ((v - sc.Center[i]) / sc.Scale[i]) * 127.0
		}
		out[i] = int8(clampInt32(q, -128, 127))
	}
	return out, nil
}

// TransformV1 normalizes a 16-feature vector for v1 XDP inference.
func (sc Scaler) TransformV1(raw []float64) ([InDim]int8, error) {
	var out [InDim]int8
	if sc.Dim != InDim {
		return out, fmt.Errorf("scaler dim %d != v1 InDim %d", sc.Dim, InDim)
	}
	vec, err := sc.Transform(raw)
	if err != nil {
		return out, err
	}
	copy(out[:], vec)
	return out, nil
}

// TransformV2 normalizes a 64-feature vector for v2 XDP inference.
func (sc Scaler) TransformV2(raw []float64) ([V2InDim]int8, error) {
	var out [V2InDim]int8
	if sc.Dim != V2InDim {
		return out, fmt.Errorf("scaler dim %d != v2 V2InDim %d", sc.Dim, V2InDim)
	}
	vec, err := sc.Transform(raw)
	if err != nil {
		return out, err
	}
	copy(out[:], vec)
	return out, nil
}

// SaveJSON atomically writes a Scaler to a JSON file.
func (sc Scaler) SaveJSON(path string) error {
	if err := sc.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode scaler: %w", err)
	}
	if err := writeFileAtomic(path, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write scaler %s: %w", path, err)
	}
	return nil
}

// LoadScalerJSON reads and validates a Scaler from a JSON file.
func LoadScalerJSON(path string) (Scaler, error) {
	data, err := readFileBounded(path, MaxJSONBytes)
	if err != nil {
		return Scaler{}, fmt.Errorf("read scaler %s: %w", path, err)
	}
	var sc Scaler
	if err := json.Unmarshal(data, &sc); err != nil {
		return Scaler{}, fmt.Errorf("decode scaler %s: %w", path, err)
	}
	if err := sc.Validate(); err != nil {
		return Scaler{}, fmt.Errorf("validate scaler %s: %w", path, err)
	}
	return sc, nil
}

// rawRecord holds one parsed unlabeled-or-labeled float vector prior to scaling.
type rawRecord struct {
	features []float64
	labelRaw string
	labelInt *int
}

// LoadV1Dataset loads a v1 (16-feature, 4-class) dataset from JSON, JSONL/NDJSON, or CSV.
func LoadV1Dataset(path string, opts DatasetOptions) ([]Sample, Scaler, error) {
	raw, err := readFileBounded(path, MaxDatasetBytes)
	if err != nil {
		return nil, Scaler{}, fmt.Errorf("read dataset %s: %w", path, err)
	}
	return ParseV1Dataset(raw, path, opts)
}

// ParseV1Dataset parses a v1 (16-feature, 4-class) dataset from bytes.
func ParseV1Dataset(raw []byte, hintPath string, opts DatasetOptions) ([]Sample, Scaler, error) {
	vecs, labels, sc, err := parseGenericDataset(raw, hintPath, InDim, OutDim, ClassNames[:], opts)
	if err != nil {
		return nil, Scaler{}, err
	}
	out := make([]Sample, len(vecs))
	for i := range vecs {
		copy(out[i].Features[:], vecs[i])
		out[i].Label = labels[i]
	}
	return out, sc, nil
}

// LoadV2Dataset loads a v2 (64-feature, 8-class) dataset from JSON, JSONL/NDJSON, or CSV.
func LoadV2Dataset(path string, opts DatasetOptions) ([]V2Sample, Scaler, error) {
	raw, err := readFileBounded(path, MaxDatasetBytes)
	if err != nil {
		return nil, Scaler{}, fmt.Errorf("read dataset %s: %w", path, err)
	}
	return ParseV2Dataset(raw, path, opts)
}

// ParseV2Dataset parses a v2 (64-feature, 8-class) dataset from bytes.
func ParseV2Dataset(raw []byte, hintPath string, opts DatasetOptions) ([]V2Sample, Scaler, error) {
	vecs, labels, sc, err := parseGenericDataset(raw, hintPath, V2InDim, V2OutDim, V2ClassNames[:], opts)
	if err != nil {
		return nil, Scaler{}, err
	}
	out := make([]V2Sample, len(vecs))
	for i := range vecs {
		copy(out[i].Features[:], vecs[i])
		out[i].Label = labels[i]
	}
	return out, sc, nil
}

func detectDatasetFormat(format, hintPath string, raw []byte) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "", DatasetFormatAuto:
		switch strings.ToLower(filepath.Ext(hintPath)) {
		case ".csv":
			return DatasetFormatCSV, nil
		case ".jsonl", ".ndjson":
			return DatasetFormatJSONL, nil
		case ".json":
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				return DatasetFormatJSONL, nil
			}
			return DatasetFormatJSON, nil
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return "", fmt.Errorf("dataset is empty")
		}
		switch trimmed[0] {
		case '[':
			return DatasetFormatJSON, nil
		case '{':
			return DatasetFormatJSONL, nil
		default:
			return DatasetFormatCSV, nil
		}
	case DatasetFormatJSON:
		return DatasetFormatJSON, nil
	case DatasetFormatJSONL, "ndjson":
		return DatasetFormatJSONL, nil
	case DatasetFormatCSV:
		return DatasetFormatCSV, nil
	default:
		return "", fmt.Errorf("unsupported dataset format %q (want auto, json, jsonl, or csv)", format)
	}
}

type jsonSampleRecord struct {
	Features []float64       `json:"features"`
	Label    json.RawMessage `json:"label"`
}

func decodeJSONLabel(raw json.RawMessage) (string, *int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil, fmt.Errorf("missing label")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", nil, err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return "", nil, fmt.Errorf("empty string label")
		}
		return s, nil, nil
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return "", nil, fmt.Errorf("invalid numeric label %s: %w", string(trimmed), err)
	}
	return "", &n, nil
}

func parseJSONRecords(raw []byte, dim int) ([]rawRecord, error) {
	var items []jsonSampleRecord
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("decode JSON dataset: %w", err)
	}
	out := make([]rawRecord, 0, len(items))
	for i, it := range items {
		if len(it.Features) != dim {
			return nil, fmt.Errorf("record[%d]: expected %d features, got %d", i, dim, len(it.Features))
		}
		for j, v := range it.Features {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, fmt.Errorf("record[%d].features[%d] is not finite", i, j)
			}
		}
		lStr, lInt, err := decodeJSONLabel(it.Label)
		if err != nil {
			return nil, fmt.Errorf("record[%d]: %w", i, err)
		}
		out = append(out, rawRecord{features: it.Features, labelRaw: lStr, labelInt: lInt})
	}
	return out, nil
}

func parseJSONLRecords(raw []byte, dim int) ([]rawRecord, error) {
	br := bufio.NewReader(bytes.NewReader(raw))
	var out []rawRecord
	lineNo := 0
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNo++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var it jsonSampleRecord
				if jErr := json.Unmarshal(trimmed, &it); jErr != nil {
					return nil, fmt.Errorf("jsonl line %d: %w", lineNo, jErr)
				}
				if len(it.Features) != dim {
					return nil, fmt.Errorf("jsonl line %d: expected %d features, got %d", lineNo, dim, len(it.Features))
				}
				for j, v := range it.Features {
					if math.IsNaN(v) || math.IsInf(v, 0) {
						return nil, fmt.Errorf("jsonl line %d: feature[%d] is not finite", lineNo, j)
					}
				}
				lStr, lInt, lErr := decodeJSONLabel(it.Label)
				if lErr != nil {
					return nil, fmt.Errorf("jsonl line %d: %w", lineNo, lErr)
				}
				out = append(out, rawRecord{features: it.Features, labelRaw: lStr, labelInt: lInt})
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read jsonl line %d: %w", lineNo, err)
		}
	}
	return out, nil
}

func parseCSVRecords(raw []byte, dim int) ([]rawRecord, error) {
	cr := csv.NewReader(bytes.NewReader(raw))
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true

	var out []rawRecord
	rowIdx := 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("csv row %d: %w", rowIdx+1, err)
		}
		rowIdx++
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			continue
		}
		if len(rec) != dim+1 {
			return nil, fmt.Errorf("csv row %d: expected %d columns (%d features + 1 label), got %d", rowIdx, dim+1, dim, len(rec))
		}
		// Automatically skip a header row if the first data row has non-numeric feature[0].
		if len(out) == 0 {
			if _, perr := strconv.ParseFloat(strings.TrimSpace(rec[0]), 64); perr != nil {
				continue
			}
		}
		feats := make([]float64, dim)
		for j := 0; j < dim; j++ {
			v, perr := strconv.ParseFloat(strings.TrimSpace(rec[j]), 64)
			if perr != nil {
				return nil, fmt.Errorf("csv row %d col %d (%q): %w", rowIdx, j, rec[j], perr)
			}
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, fmt.Errorf("csv row %d col %d is not finite", rowIdx, j)
			}
			feats[j] = v
		}
		lblRaw := strings.TrimSpace(rec[dim])
		if lblRaw == "" {
			return nil, fmt.Errorf("csv row %d: empty label", rowIdx)
		}
		if n, perr := strconv.Atoi(lblRaw); perr == nil {
			nCopy := n
			out = append(out, rawRecord{features: feats, labelInt: &nCopy})
		} else {
			out = append(out, rawRecord{features: feats, labelRaw: lblRaw})
		}
	}
	return out, nil
}

func resolveLabels(records []rawRecord, outDim int, builtinNames []string, explicitLabels []string) ([]int, []string, error) {
	labelToIdx := make(map[string]int, outDim)
	var table []string

	if len(explicitLabels) > 0 {
		if len(explicitLabels) > outDim {
			return nil, nil, fmt.Errorf("too many explicit labels (%d > max %d)", len(explicitLabels), outDim)
		}
		table = make([]string, len(explicitLabels))
		for i, name := range explicitLabels {
			norm := strings.TrimSpace(name)
			if norm == "" {
				return nil, nil, fmt.Errorf("explicit label[%d] is empty", i)
			}
			if _, dup := labelToIdx[norm]; dup {
				return nil, nil, fmt.Errorf("duplicate explicit label %q", norm)
			}
			labelToIdx[norm] = i
			table[i] = norm
		}
	} else {
		// Check if any string labels appear; if all match built-in class names, preserve canonical indices.
		seenStr := make(map[string]bool)
		for _, r := range records {
			if r.labelInt == nil {
				seenStr[r.labelRaw] = true
			}
		}
		if len(seenStr) > 0 {
			builtinMap := make(map[string]int, len(builtinNames))
			for i, name := range builtinNames {
				builtinMap[name] = i
			}
			allBuiltin := true
			for s := range seenStr {
				if _, ok := builtinMap[s]; !ok {
					allBuiltin = false
					break
				}
			}
			if allBuiltin {
				table = append([]string(nil), builtinNames...)
				for k, v := range builtinMap {
					labelToIdx[k] = v
				}
			} else {
				sorted := make([]string, 0, len(seenStr))
				for s := range seenStr {
					sorted = append(sorted, s)
				}
				sort.Strings(sorted)
				if len(sorted) > outDim {
					return nil, nil, fmt.Errorf("dataset has %d distinct string labels, max supported is %d", len(sorted), outDim)
				}
				table = sorted
				for i, s := range sorted {
					labelToIdx[s] = i
				}
			}
		}
	}

	labels := make([]int, len(records))
	for i, r := range records {
		if r.labelInt != nil {
			lbl := *r.labelInt
			if lbl < 0 || lbl >= outDim {
				return nil, nil, fmt.Errorf("record[%d] label %d out of range [0..%d]", i, lbl, outDim-1)
			}
			labels[i] = lbl
			continue
		}
		idx, ok := labelToIdx[r.labelRaw]
		if !ok {
			return nil, nil, fmt.Errorf("record[%d]: unknown string label %q", i, r.labelRaw)
		}
		labels[i] = idx
	}
	return labels, table, nil
}

func fitScaler(records []rawRecord, dim int, mode string, labels []string) (Scaler, error) {
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = ScaleAuto
	}
	if normMode == ScaleAuto {
		allInt8 := true
		for _, r := range records {
			for _, v := range r.features {
				if v < -128 || v > 127 || math.Trunc(v) != v {
					allInt8 = false
					break
				}
			}
			if !allInt8 {
				break
			}
		}
		if allInt8 {
			normMode = ScaleNone
		} else {
			normMode = ScaleMaxAbs
		}
	}

	sc := Scaler{
		Mode:   normMode,
		Dim:    dim,
		Center: make([]float64, dim),
		Scale:  make([]float64, dim),
		Labels: labels,
	}

	switch normMode {
	case ScaleNone:
		for j := 0; j < dim; j++ {
			sc.Scale[j] = 1.0
		}
	case ScaleMaxAbs:
		for j := 0; j < dim; j++ {
			maxA := 0.0
			for _, r := range records {
				if a := math.Abs(r.features[j]); a > maxA {
					maxA = a
				}
			}
			if maxA < 1e-12 {
				maxA = 1.0
			}
			sc.Scale[j] = maxA
		}
	case ScaleMinMax:
		for j := 0; j < dim; j++ {
			lo := records[0].features[j]
			hi := lo
			for _, r := range records[1:] {
				v := r.features[j]
				if v < lo {
					lo = v
				}
				if v > hi {
					hi = v
				}
			}
			sc.Center[j] = 0.5 * (lo + hi)
			half := 0.5 * (hi - lo)
			if half < 1e-12 {
				half = 1.0
			}
			sc.Scale[j] = half
		}
	case ScaleZScore:
		invN := 1.0 / float64(len(records))
		for j := 0; j < dim; j++ {
			mean := 0.0
			for _, r := range records {
				mean += r.features[j]
			}
			mean *= invN
			varSum := 0.0
			for _, r := range records {
				d := r.features[j] - mean
				varSum += d * d
			}
			std := math.Sqrt(varSum * invN)
			if std < 1e-12 {
				std = 1.0
			}
			// Map +-3 sigma into [-127..+127].
			sc.Center[j] = mean
			sc.Scale[j] = 3.0 * std
		}
	default:
		return Scaler{}, fmt.Errorf("unsupported scale mode %q (want auto, none, maxabs, minmax, or zscore)", mode)
	}
	return sc, nil
}

func parseGenericDataset(raw []byte, hintPath string, dim, outDim int, builtinNames []string, opts DatasetOptions) ([][]int8, []int, Scaler, error) {
	fmtName, err := detectDatasetFormat(opts.Format, hintPath, raw)
	if err != nil {
		return nil, nil, Scaler{}, err
	}
	var records []rawRecord
	switch fmtName {
	case DatasetFormatJSON:
		records, err = parseJSONRecords(raw, dim)
	case DatasetFormatJSONL:
		records, err = parseJSONLRecords(raw, dim)
	case DatasetFormatCSV:
		records, err = parseCSVRecords(raw, dim)
	}
	if err != nil {
		return nil, nil, Scaler{}, err
	}
	if len(records) == 0 {
		return nil, nil, Scaler{}, fmt.Errorf("dataset contains 0 records")
	}

	explicit := opts.Labels
	if len(explicit) == 0 && opts.Scaler != nil && len(opts.Scaler.Labels) > 0 {
		explicit = opts.Scaler.Labels
	}
	labels, labelTable, err := resolveLabels(records, outDim, builtinNames, explicit)
	if err != nil {
		return nil, nil, Scaler{}, err
	}

	var sc Scaler
	if opts.Scaler != nil {
		sc = *opts.Scaler
		if sc.Dim != dim {
			return nil, nil, Scaler{}, fmt.Errorf("provided scaler dim %d != dataset dim %d", sc.Dim, dim)
		}
		if err := sc.Validate(); err != nil {
			return nil, nil, Scaler{}, fmt.Errorf("invalid provided scaler: %w", err)
		}
	} else {
		sc, err = fitScaler(records, dim, opts.Scale, labelTable)
		if err != nil {
			return nil, nil, Scaler{}, err
		}
	}

	vecs := make([][]int8, len(records))
	for i, r := range records {
		v, err := sc.Transform(r.features)
		if err != nil {
			return nil, nil, Scaler{}, fmt.Errorf("record[%d]: %w", i, err)
		}
		vecs[i] = v
	}
	return vecs, labels, sc, nil
}

// SplitV1Dataset performs a deterministic stratified train/test split of v1 samples.
func SplitV1Dataset(samples []Sample, trainRatio float64, seed int64) (train, test []Sample, err error) {
	trainIdx, testIdx, err := stratifiedSplitIndices(len(samples), func(i int) int { return samples[i].Label }, OutDim, trainRatio, seed)
	if err != nil {
		return nil, nil, err
	}
	train = make([]Sample, len(trainIdx))
	for i, idx := range trainIdx {
		train[i] = samples[idx]
	}
	test = make([]Sample, len(testIdx))
	for i, idx := range testIdx {
		test[i] = samples[idx]
	}
	return train, test, nil
}

// SplitV2Dataset performs a deterministic stratified train/test split of v2 samples.
func SplitV2Dataset(samples []V2Sample, trainRatio float64, seed int64) (train, test []V2Sample, err error) {
	trainIdx, testIdx, err := stratifiedSplitIndices(len(samples), func(i int) int { return samples[i].Label }, V2OutDim, trainRatio, seed)
	if err != nil {
		return nil, nil, err
	}
	train = make([]V2Sample, len(trainIdx))
	for i, idx := range trainIdx {
		train[i] = samples[idx]
	}
	test = make([]V2Sample, len(testIdx))
	for i, idx := range testIdx {
		test[i] = samples[idx]
	}
	return train, test, nil
}

func stratifiedSplitIndices(n int, labelOf func(int) int, outDim int, trainRatio float64, seed int64) (trainIdx, testIdx []int, err error) {
	if n == 0 {
		return nil, nil, fmt.Errorf("cannot split empty dataset")
	}
	if trainRatio <= 0 || trainRatio > 1.0 || math.IsNaN(trainRatio) {
		return nil, nil, fmt.Errorf("train ratio %v must be in (0, 1]", trainRatio)
	}
	buckets := make([][]int, outDim)
	for i := 0; i < n; i++ {
		lbl := labelOf(i)
		if lbl < 0 || lbl >= outDim {
			return nil, nil, fmt.Errorf("sample[%d] label %d out of range [0..%d]", i, lbl, outDim-1)
		}
		buckets[lbl] = append(buckets[lbl], i)
	}
	rng := rand.New(rand.NewSource(seed))
	for _, b := range buckets {
		if len(b) == 0 {
			continue
		}
		rng.Shuffle(len(b), func(i, j int) { b[i], b[j] = b[j], b[i] })
		if trainRatio >= 1.0 || len(b) == 1 {
			trainIdx = append(trainIdx, b...)
			continue
		}
		cut := int(math.Round(float64(len(b)) * trainRatio))
		if cut < 1 {
			cut = 1
		}
		if cut >= len(b) {
			cut = len(b) - 1
		}
		trainIdx = append(trainIdx, b[:cut]...)
		testIdx = append(testIdx, b[cut:]...)
	}
	rng.Shuffle(len(trainIdx), func(i, j int) { trainIdx[i], trainIdx[j] = trainIdx[j], trainIdx[i] })
	rng.Shuffle(len(testIdx), func(i, j int) { testIdx[i], testIdx[j] = testIdx[j], testIdx[i] })
	return trainIdx, testIdx, nil
}
