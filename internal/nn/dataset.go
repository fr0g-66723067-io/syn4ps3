package nn

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxDatasetBytes caps BYO dataset file reads by default (1 GiB).
	// Callers can override or disable this cap via DatasetOptions.MaxBytes.
	MaxDatasetBytes int64 = 1024 * 1024 * 1024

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

var errDatasetTooLarge = errors.New("dataset exceeds max allowed size")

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
	// MaxBytes caps dataset file reads in LoadV1Dataset / LoadV2Dataset (and Parse* when > 0).
	// Zero uses MaxDatasetBytes (1 GiB); negative values disable the size cap.
	MaxBytes int64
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

type boundedDatasetReader struct {
	r        io.Reader
	path     string
	maxBytes int64
	read     int64
}

func (b *boundedDatasetReader) Read(p []byte) (int, error) {
	if b.maxBytes <= 0 {
		return b.r.Read(p)
	}
	rem := b.maxBytes - b.read
	if rem <= 0 {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: file %s exceeds max allowed size %d bytes", errDatasetTooLarge, b.path, b.maxBytes)
		}
		return 0, err
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := b.r.Read(p)
	b.read += int64(n)
	return n, err
}

func effectiveDatasetMaxBytes(opt int64) int64 {
	if opt == 0 {
		return MaxDatasetBytes
	}
	if opt < 0 {
		return 0 // unlimited
	}
	return opt
}

func openDatasetReader(path string, opts DatasetOptions) (io.Reader, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read dataset %s: %w", path, err)
	}
	maxBytes := effectiveDatasetMaxBytes(opts.MaxBytes)
	if maxBytes > 0 {
		if fi, statErr := f.Stat(); statErr == nil && fi.Mode().IsRegular() && fi.Size() > maxBytes {
			_ = f.Close()
			return nil, nil, fmt.Errorf("read dataset %s: file %s exceeds max allowed size %d bytes", path, path, maxBytes)
		}
		return &boundedDatasetReader{r: f, path: path, maxBytes: maxBytes}, func() { _ = f.Close() }, nil
	}
	return f, func() { _ = f.Close() }, nil
}

type labelEntry struct {
	raw   string
	val   int
	isInt bool
}

type parsedDataset struct {
	dim       int
	n         int
	direct    bool      // true when features are transformed directly into flatInt8
	directSc  *Scaler   // non-nil when using pre-fitted Scaler; nil with direct=true means ScaleNone
	flatInt8  []int8    // len == n * dim when direct == true
	flatFloat []float64 // len == n * dim when direct == false
	labels    []labelEntry
}

func (p *parsedDataset) addRow(feats []float64, lbl labelEntry) {
	if p.direct {
		start := len(p.flatInt8)
		end := start + p.dim
		if cap(p.flatInt8) < end {
			newCap := cap(p.flatInt8) * 2
			if newCap < end {
				newCap = end * 2
				if newCap < 1024*p.dim {
					newCap = 1024 * p.dim
				}
			}
			grown := make([]int8, end, newCap)
			copy(grown, p.flatInt8)
			p.flatInt8 = grown
		} else {
			p.flatInt8 = p.flatInt8[:end]
		}
		dst := p.flatInt8[start:end]
		if p.directSc != nil && p.directSc.Mode != ScaleNone {
			sc := p.directSc
			for j, v := range feats {
				q := ((v - sc.Center[j]) / sc.Scale[j]) * 127.0
				dst[j] = int8(clampInt32(q, -128, 127))
			}
		} else {
			for j, v := range feats {
				dst[j] = int8(clampInt32(v, -128, 127))
			}
		}
	} else {
		p.flatFloat = append(p.flatFloat, feats...)
	}
	p.labels = append(p.labels, lbl)
	p.n++
}

// LoadV1Dataset streams and loads a v1 (16-feature, 4-class) dataset from JSON, JSONL/NDJSON, or CSV.
func LoadV1Dataset(path string, opts DatasetOptions) ([]Sample, Scaler, error) {
	r, closeFn, err := openDatasetReader(path, opts)
	if err != nil {
		return nil, Scaler{}, err
	}
	defer closeFn()
	flat, labels, sc, err := parseGenericDatasetReader(r, path, InDim, OutDim, ClassNames[:], opts)
	if err != nil {
		if errors.Is(err, errDatasetTooLarge) {
			return nil, Scaler{}, fmt.Errorf("read dataset %s: %w", path, err)
		}
		return nil, Scaler{}, err
	}
	out := make([]Sample, len(labels))
	for i, lbl := range labels {
		copy(out[i].Features[:], flat[i*InDim:(i+1)*InDim])
		out[i].Label = lbl
	}
	return out, sc, nil
}

// ParseV1Dataset parses a v1 (16-feature, 4-class) dataset from bytes.
func ParseV1Dataset(raw []byte, hintPath string, opts DatasetOptions) ([]Sample, Scaler, error) {
	if opts.MaxBytes > 0 && int64(len(raw)) > opts.MaxBytes {
		return nil, Scaler{}, fmt.Errorf("file %s exceeds max allowed size %d bytes", hintPath, opts.MaxBytes)
	}
	flat, labels, sc, err := parseGenericDatasetReader(bytes.NewReader(raw), hintPath, InDim, OutDim, ClassNames[:], opts)
	if err != nil {
		return nil, Scaler{}, err
	}
	out := make([]Sample, len(labels))
	for i, lbl := range labels {
		copy(out[i].Features[:], flat[i*InDim:(i+1)*InDim])
		out[i].Label = lbl
	}
	return out, sc, nil
}

// LoadV2Dataset streams and loads a v2 (64-feature, 8-class) dataset from JSON, JSONL/NDJSON, or CSV.
func LoadV2Dataset(path string, opts DatasetOptions) ([]V2Sample, Scaler, error) {
	r, closeFn, err := openDatasetReader(path, opts)
	if err != nil {
		return nil, Scaler{}, err
	}
	defer closeFn()
	flat, labels, sc, err := parseGenericDatasetReader(r, path, V2InDim, V2OutDim, V2ClassNames[:], opts)
	if err != nil {
		if errors.Is(err, errDatasetTooLarge) {
			return nil, Scaler{}, fmt.Errorf("read dataset %s: %w", path, err)
		}
		return nil, Scaler{}, err
	}
	out := make([]V2Sample, len(labels))
	for i, lbl := range labels {
		copy(out[i].Features[:], flat[i*V2InDim:(i+1)*V2InDim])
		out[i].Label = lbl
	}
	return out, sc, nil
}

// ParseV2Dataset parses a v2 (64-feature, 8-class) dataset from bytes.
func ParseV2Dataset(raw []byte, hintPath string, opts DatasetOptions) ([]V2Sample, Scaler, error) {
	if opts.MaxBytes > 0 && int64(len(raw)) > opts.MaxBytes {
		return nil, Scaler{}, fmt.Errorf("file %s exceeds max allowed size %d bytes", hintPath, opts.MaxBytes)
	}
	flat, labels, sc, err := parseGenericDatasetReader(bytes.NewReader(raw), hintPath, V2InDim, V2OutDim, V2ClassNames[:], opts)
	if err != nil {
		return nil, Scaler{}, err
	}
	out := make([]V2Sample, len(labels))
	for i, lbl := range labels {
		copy(out[i].Features[:], flat[i*V2InDim:(i+1)*V2InDim])
		out[i].Label = lbl
	}
	return out, sc, nil
}

func peekFirstNonSpace(br *bufio.Reader) (byte, bool, error) {
	for {
		b, err := br.ReadByte()
		if err == io.EOF {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, err
		}
		switch b {
		case ' ', '\t', '\r', '\n', '\v', '\f':
			continue
		default:
			if uerr := br.UnreadByte(); uerr != nil {
				return 0, false, uerr
			}
			return b, true, nil
		}
	}
}

func detectDatasetFormatReader(format, hintPath string, br *bufio.Reader) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "", DatasetFormatAuto:
		switch strings.ToLower(filepath.Ext(hintPath)) {
		case ".csv":
			return DatasetFormatCSV, nil
		case ".jsonl", ".ndjson":
			return DatasetFormatJSONL, nil
		case ".json":
			first, ok, err := peekFirstNonSpace(br)
			if err != nil {
				return "", err
			}
			if ok && first == '{' {
				return DatasetFormatJSONL, nil
			}
			return DatasetFormatJSON, nil
		}
		first, ok, err := peekFirstNonSpace(br)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", fmt.Errorf("dataset is empty")
		}
		switch first {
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

func decodeJSONLabel(raw json.RawMessage) (labelEntry, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return labelEntry{}, fmt.Errorf("missing label")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return labelEntry{}, err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return labelEntry{}, fmt.Errorf("empty string label")
		}
		return labelEntry{raw: s}, nil
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return labelEntry{}, fmt.Errorf("invalid numeric label %s: %w", string(trimmed), err)
	}
	return labelEntry{val: n, isInt: true}, nil
}

func parseJSONRecordsReader(br *bufio.Reader, dst *parsedDataset) error {
	dec := json.NewDecoder(br)
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON dataset: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return fmt.Errorf("decode JSON dataset: expected JSON array '['")
	}
	idx := 0
	for dec.More() {
		var it jsonSampleRecord
		if err := dec.Decode(&it); err != nil {
			return fmt.Errorf("decode JSON dataset: %w", err)
		}
		if len(it.Features) != dst.dim {
			return fmt.Errorf("record[%d]: expected %d features, got %d", idx, dst.dim, len(it.Features))
		}
		for j, v := range it.Features {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return fmt.Errorf("record[%d].features[%d] is not finite", idx, j)
			}
		}
		lbl, err := decodeJSONLabel(it.Label)
		if err != nil {
			return fmt.Errorf("record[%d]: %w", idx, err)
		}
		dst.addRow(it.Features, lbl)
		idx++
	}
	tok, err = dec.Token()
	if err != nil {
		return fmt.Errorf("decode JSON dataset: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != ']' {
		return fmt.Errorf("decode JSON dataset: expected closing ']'")
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("decode JSON dataset: unexpected trailing token")
		}
		return fmt.Errorf("decode JSON dataset: %w", err)
	}
	return nil
}

func parseJSONLRecordsReader(br *bufio.Reader, dst *parsedDataset) error {
	lineNo := 0
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNo++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var it jsonSampleRecord
				if jErr := json.Unmarshal(trimmed, &it); jErr != nil {
					return fmt.Errorf("jsonl line %d: %w", lineNo, jErr)
				}
				if len(it.Features) != dst.dim {
					return fmt.Errorf("jsonl line %d: expected %d features, got %d", lineNo, dst.dim, len(it.Features))
				}
				for j, v := range it.Features {
					if math.IsNaN(v) || math.IsInf(v, 0) {
						return fmt.Errorf("jsonl line %d: feature[%d] is not finite", lineNo, j)
					}
				}
				lbl, lErr := decodeJSONLabel(it.Label)
				if lErr != nil {
					return fmt.Errorf("jsonl line %d: %w", lineNo, lErr)
				}
				dst.addRow(it.Features, lbl)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read jsonl line %d: %w", lineNo, err)
		}
	}
	return nil
}

func parseCSVRecordsReader(br *bufio.Reader, dst *parsedDataset) error {
	cr := csv.NewReader(br)
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	cr.ReuseRecord = true

	feats := make([]float64, dst.dim)
	rowIdx := 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("csv row %d: %w", rowIdx+1, err)
		}
		rowIdx++
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			continue
		}
		if len(rec) != dst.dim+1 {
			return fmt.Errorf("csv row %d: expected %d columns (%d features + 1 label), got %d", rowIdx, dst.dim+1, dst.dim, len(rec))
		}
		// Automatically skip a header row if the first data row has non-numeric feature[0].
		if dst.n == 0 {
			if _, perr := strconv.ParseFloat(strings.TrimSpace(rec[0]), 64); perr != nil {
				continue
			}
		}
		for j := 0; j < dst.dim; j++ {
			v, perr := strconv.ParseFloat(strings.TrimSpace(rec[j]), 64)
			if perr != nil {
				return fmt.Errorf("csv row %d col %d (%q): %w", rowIdx, j, rec[j], perr)
			}
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return fmt.Errorf("csv row %d col %d is not finite", rowIdx, j)
			}
			feats[j] = v
		}
		lblRaw := strings.TrimSpace(rec[dst.dim])
		if lblRaw == "" {
			return fmt.Errorf("csv row %d: empty label", rowIdx)
		}
		if n, perr := strconv.Atoi(lblRaw); perr == nil {
			dst.addRow(feats, labelEntry{val: n, isInt: true})
		} else {
			dst.addRow(feats, labelEntry{raw: strings.Clone(lblRaw)})
		}
	}
	return nil
}

func resolveLabels(entries []labelEntry, outDim int, builtinNames []string, explicitLabels []string) ([]int, []string, error) {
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
		for _, r := range entries {
			if !r.isInt {
				seenStr[r.raw] = true
			}
		}
		if len(seenStr) > 0 {
			candidates := [][]string{builtinNames}
			if outDim == V2OutDim {
				candidates = append(candidates, AIAttackerClassNames[:], SysClassNames[:])
			}
			matched := false
			for _, cand := range candidates {
				candMap := make(map[string]int, len(cand))
				for i, name := range cand {
					candMap[name] = i
				}
				allMatch := true
				for s := range seenStr {
					if _, ok := candMap[s]; !ok {
						allMatch = false
						break
					}
				}
				if allMatch {
					table = append([]string(nil), cand...)
					for k, v := range candMap {
						labelToIdx[k] = v
					}
					matched = true
					break
				}
			}
			if !matched {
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

	labels := make([]int, len(entries))
	for i, r := range entries {
		if r.isInt {
			if r.val < 0 || r.val >= outDim {
				return nil, nil, fmt.Errorf("record[%d] label %d out of range [0..%d]", i, r.val, outDim-1)
			}
			labels[i] = r.val
			continue
		}
		idx, ok := labelToIdx[r.raw]
		if !ok {
			return nil, nil, fmt.Errorf("record[%d]: unknown string label %q", i, r.raw)
		}
		labels[i] = idx
	}
	return labels, table, nil
}

func fitScalerFlat(flat []float64, n, dim int, mode string, labels []string) (Scaler, error) {
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = ScaleAuto
	}
	if normMode == ScaleAuto {
		allInt8 := true
		for _, v := range flat {
			if v < -128 || v > 127 || math.Trunc(v) != v {
				allInt8 = false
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
		for i := 0; i < n; i++ {
			row := flat[i*dim : (i+1)*dim]
			for j, v := range row {
				if a := math.Abs(v); a > sc.Scale[j] {
					sc.Scale[j] = a
				}
			}
		}
		for j := 0; j < dim; j++ {
			if sc.Scale[j] < 1e-12 {
				sc.Scale[j] = 1.0
			}
		}
	case ScaleMinMax:
		lo := make([]float64, dim)
		hi := make([]float64, dim)
		copy(lo, flat[:dim])
		copy(hi, flat[:dim])
		for i := 1; i < n; i++ {
			row := flat[i*dim : (i+1)*dim]
			for j, v := range row {
				if v < lo[j] {
					lo[j] = v
				}
				if v > hi[j] {
					hi[j] = v
				}
			}
		}
		for j := 0; j < dim; j++ {
			sc.Center[j] = 0.5 * (lo[j] + hi[j])
			half := 0.5 * (hi[j] - lo[j])
			if half < 1e-12 {
				half = 1.0
			}
			sc.Scale[j] = half
		}
	case ScaleZScore:
		invN := 1.0 / float64(n)
		means := make([]float64, dim)
		for i := 0; i < n; i++ {
			row := flat[i*dim : (i+1)*dim]
			for j, v := range row {
				means[j] += v
			}
		}
		for j := 0; j < dim; j++ {
			means[j] *= invN
		}
		varSums := make([]float64, dim)
		for i := 0; i < n; i++ {
			row := flat[i*dim : (i+1)*dim]
			for j, v := range row {
				d := v - means[j]
				varSums[j] += d * d
			}
		}
		for j := 0; j < dim; j++ {
			std := math.Sqrt(varSums[j] * invN)
			if std < 1e-12 {
				std = 1.0
			}
			// Map +-3 sigma into [-127..+127].
			sc.Center[j] = means[j]
			sc.Scale[j] = 3.0 * std
		}
	default:
		return Scaler{}, fmt.Errorf("unsupported scale mode %q (want auto, none, maxabs, minmax, or zscore)", mode)
	}
	return sc, nil
}

func parseGenericDatasetReader(r io.Reader, hintPath string, dim, outDim int, builtinNames []string, opts DatasetOptions) ([]int8, []int, Scaler, error) {
	var providedSc *Scaler
	normScale := strings.ToLower(strings.TrimSpace(opts.Scale))
	if normScale == "" {
		normScale = ScaleAuto
	}
	if opts.Scaler != nil {
		sc := *opts.Scaler
		if sc.Dim != dim {
			return nil, nil, Scaler{}, fmt.Errorf("provided scaler dim %d != dataset dim %d", sc.Dim, dim)
		}
		if err := sc.Validate(); err != nil {
			return nil, nil, Scaler{}, fmt.Errorf("invalid provided scaler: %w", err)
		}
		providedSc = &sc
	} else {
		switch normScale {
		case ScaleAuto, ScaleNone, ScaleMaxAbs, ScaleMinMax, ScaleZScore:
		default:
			return nil, nil, Scaler{}, fmt.Errorf("unsupported scale mode %q (want auto, none, maxabs, minmax, or zscore)", opts.Scale)
		}
	}

	br := bufio.NewReaderSize(r, 64*1024)
	fmtName, err := detectDatasetFormatReader(opts.Format, hintPath, br)
	if err != nil {
		return nil, nil, Scaler{}, err
	}

	dst := parsedDataset{
		dim:      dim,
		direct:   providedSc != nil || normScale == ScaleNone,
		directSc: providedSc,
	}
	switch fmtName {
	case DatasetFormatJSON:
		err = parseJSONRecordsReader(br, &dst)
	case DatasetFormatJSONL:
		err = parseJSONLRecordsReader(br, &dst)
	case DatasetFormatCSV:
		err = parseCSVRecordsReader(br, &dst)
	}
	if err != nil {
		return nil, nil, Scaler{}, err
	}
	if dst.n == 0 {
		return nil, nil, Scaler{}, fmt.Errorf("dataset contains 0 records")
	}

	explicit := opts.Labels
	if len(explicit) == 0 && providedSc != nil && len(providedSc.Labels) > 0 {
		explicit = providedSc.Labels
	}
	labels, labelTable, err := resolveLabels(dst.labels, outDim, builtinNames, explicit)
	if err != nil {
		return nil, nil, Scaler{}, err
	}

	if dst.direct {
		if providedSc != nil {
			return dst.flatInt8, labels, *providedSc, nil
		}
		sc := Scaler{
			Mode:   ScaleNone,
			Dim:    dim,
			Center: make([]float64, dim),
			Scale:  make([]float64, dim),
			Labels: labelTable,
		}
		for j := 0; j < dim; j++ {
			sc.Scale[j] = 1.0
		}
		return dst.flatInt8, labels, sc, nil
	}

	sc, err := fitScalerFlat(dst.flatFloat, dst.n, dim, normScale, labelTable)
	if err != nil {
		return nil, nil, Scaler{}, err
	}
	flatInt8 := make([]int8, dst.n*dim)
	if sc.Mode == ScaleNone {
		for idx, v := range dst.flatFloat {
			flatInt8[idx] = int8(clampInt32(v, -128, 127))
		}
	} else {
		for i := 0; i < dst.n; i++ {
			base := i * dim
			for j := 0; j < dim; j++ {
				q := ((dst.flatFloat[base+j] - sc.Center[j]) / sc.Scale[j]) * 127.0
				flatInt8[base+j] = int8(clampInt32(q, -128, 127))
			}
		}
	}
	return flatInt8, labels, sc, nil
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
