package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/metrics"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/sysmeta"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// parseSysEnforceCLI accepts both the canonical BPF names (sigstop/sigkill) and
// the user-facing CLI spellings (signal-stop/signal-kill), returning the BPF
// mode byte plus the canonical CLI spelling.
func parseSysEnforceCLI(s string) (uint8, string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "audit":
		return synbpf.SysEnforceAudit, "audit", nil
	case "lsm":
		return synbpf.SysEnforceLSM, "lsm", nil
	case "signal-stop", "sigstop":
		return synbpf.SysEnforceSigStop, "signal-stop", nil
	case "signal-kill", "sigkill":
		return synbpf.SysEnforceSigKill, "signal-kill", nil
	default:
		return 0, "", fmt.Errorf("unknown sys enforce mode %q (want audit, lsm, signal-stop, or signal-kill)", s)
	}
}

func parseSysLabel(s string) (int, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return 0, fmt.Errorf("empty label")
	}
	for i, name := range nn.SysClassNames {
		if t == name || strings.EqualFold(t, name) {
			return i, nil
		}
	}
	n, err := strconv.Atoi(t)
	if err != nil || n < 0 || n >= nn.V2OutDim {
		return 0, fmt.Errorf("unknown sys label %q (want %s or 0..%d)", s, strings.Join(nn.SysClassNames[:], ","), nn.V2OutDim-1)
	}
	return n, nil
}

func parseLabelMap(spec string) (map[string]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	out := make(map[string]int)
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		var src, dst string
		switch {
		case strings.Contains(item, "->"):
			parts := strings.SplitN(item, "->", 2)
			src, dst = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		case strings.Contains(item, "="):
			parts := strings.SplitN(item, "=", 2)
			src, dst = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		case strings.Contains(item, ":"):
			parts := strings.SplitN(item, ":", 2)
			src, dst = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		default:
			return nil, fmt.Errorf("invalid --label-map entry %q (want src=dst)", item)
		}
		if src == "" || dst == "" {
			return nil, fmt.Errorf("invalid --label-map entry %q (want src=dst)", item)
		}
		idx, err := parseSysLabel(dst)
		if err != nil {
			return nil, fmt.Errorf("--label-map %q: %w", item, err)
		}
		out[src] = idx
		out[strings.ToLower(src)] = idx
	}
	return out, nil
}

func lookupLabelMap(m map[string]int, raw string) (int, bool) {
	if len(m) == 0 {
		return 0, false
	}
	if v, ok := m[raw]; ok {
		return v, true
	}
	v, ok := m[strings.ToLower(strings.TrimSpace(raw))]
	return v, ok
}

func parseUint32ListCLI(spec string) ([]uint32, error) {
	raw := strings.TrimSpace(spec)
	if raw == "" {
		return nil, nil
	}
	var out []uint32
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		v, err := strconv.ParseUint(tok, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid uint32 %q: %w", tok, err)
		}
		out = append(out, uint32(v))
	}
	return out, nil
}

func resolveCgroupSpec(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty cgroup spec")
	}
	if strings.HasPrefix(s, "/") {
		return synbpf.ResolveCgroupID(s)
	}
	v, err := strconv.ParseUint(s, 0, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid cgroup id/path %q (want uint64 or /sys/fs/cgroup/... path)", s)
	}
	return v, nil
}

func parseBinaryInodeListCLI(spec string) ([]synbpf.SysInodeKey, error) {
	raw := strings.TrimSpace(spec)
	if raw == "" {
		return nil, nil
	}
	var out []synbpf.SysInodeKey
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		key, err := synbpf.ResolveBinaryInode(tok)
		if err != nil {
			return nil, fmt.Errorf("invalid binary %q: %w", tok, err)
		}
		out = append(out, key)
	}
	return out, nil
}

func parseCgroupListCLI(spec string) ([]uint64, error) {
	raw := strings.TrimSpace(spec)
	if raw == "" {
		return nil, nil
	}
	var out []uint64
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		id, err := resolveCgroupSpec(tok)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func parseCommListCLI(spec string) []string {
	raw := strings.TrimSpace(spec)
	if raw == "" {
		return nil
	}
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func parseMask32CLI(spec string) (uint32, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, fmt.Errorf("empty mask")
	}
	v, err := strconv.ParseUint(spec, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid uint32 mask %q: %w", spec, err)
	}
	return uint32(v), nil
}

// normalizeSysDataset rewrites a dataset to a temp JSONL/CSV file when
// --label-col or --label-map requires label extraction/remapping that
// nn.LoadV2Dataset does not perform natively.
func normalizeSysDataset(path, format, labelCol string, labelMap map[string]int) (string, func(), error) {
	if labelCol == "" && len(labelMap) == 0 {
		return path, func() {}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("read dataset %s: %w", path, err)
	}
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" || f == nn.DatasetFormatAuto {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".csv":
			f = nn.DatasetFormatCSV
		case ".jsonl", ".ndjson":
			f = nn.DatasetFormatJSONL
		case ".json":
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				f = nn.DatasetFormatJSONL
			} else {
				f = nn.DatasetFormatJSON
			}
		default:
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 && (trimmed[0] == '[' || trimmed[0] == '{') {
				if trimmed[0] == '[' {
					f = nn.DatasetFormatJSON
				} else {
					f = nn.DatasetFormatJSONL
				}
			} else {
				f = nn.DatasetFormatCSV
			}
		}
	}

	switch f {
	case nn.DatasetFormatCSV:
		return normalizeSysCSV(raw, labelCol, labelMap)
	case nn.DatasetFormatJSON, nn.DatasetFormatJSONL:
		return normalizeSysJSON(raw, f, labelCol, labelMap)
	default:
		return "", nil, fmt.Errorf("unsupported dataset format %q", format)
	}
}

func normalizeSysLabelValue(raw string, labelMap map[string]int) (any, error) {
	if v, ok := lookupLabelMap(labelMap, raw); ok {
		return v, nil
	}
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
		if n < 0 || n >= nn.V2OutDim {
			return nil, fmt.Errorf("label %d out of range [0..%d]", n, nn.V2OutDim-1)
		}
		return n, nil
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("empty label")
	}
	return strings.TrimSpace(raw), nil
}

func normalizeSysCSV(raw []byte, labelCol string, labelMap map[string]int) (string, func(), error) {
	cr := csv.NewReader(bytes.NewReader(raw))
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	cr.Comment = '#'
	var rows [][]string
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, fmt.Errorf("parse csv dataset: %w", err)
		}
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			continue
		}
		rows = append(rows, rec)
	}
	if len(rows) == 0 {
		return "", nil, fmt.Errorf("csv dataset is empty")
	}
	hasHeader := false
	if _, err := strconv.ParseFloat(strings.TrimSpace(rows[0][0]), 64); err != nil {
		hasHeader = true
	}
	width := len(rows[0])
	labelIdx := -1
	if hasHeader {
		if labelCol != "" {
			for i, name := range rows[0] {
				if strings.EqualFold(strings.TrimSpace(name), labelCol) {
					labelIdx = i
					break
				}
			}
			if labelIdx < 0 {
				if n, err := strconv.Atoi(labelCol); err == nil && n >= 0 && n < width {
					labelIdx = n
				}
			}
		} else {
			for i, name := range rows[0] {
				if strings.EqualFold(strings.TrimSpace(name), "label") {
					labelIdx = i
					break
				}
			}
			if labelIdx < 0 {
				labelIdx = width - 1
			}
		}
	} else if labelCol != "" {
		n, err := strconv.Atoi(labelCol)
		if err != nil || n < 0 || n >= width {
			return "", nil, fmt.Errorf("--label-col %q: numeric column index required for headerless CSV", labelCol)
		}
		labelIdx = n
	} else {
		labelIdx = width - 1
	}
	if labelIdx < 0 || labelIdx >= width {
		return "", nil, fmt.Errorf("--label-col %q: column not found", labelCol)
	}
	featCols := make([]int, 0, nn.V2InDim)
	for i := 0; i < width; i++ {
		if i != labelIdx {
			featCols = append(featCols, i)
		}
	}
	if len(featCols) != nn.V2InDim {
		return "", nil, fmt.Errorf("csv dataset has %d feature columns, want %d", len(featCols), nn.V2InDim)
	}

	f, err := os.CreateTemp("", "syn4ps3-sys-ds-*.csv")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.Remove(f.Name()) }
	cw := csv.NewWriter(f)
	header := make([]string, 0, nn.V2InDim+1)
	for i := range nn.V2InDim {
		header = append(header, "f"+strconv.Itoa(i))
	}
	header = append(header, "label")
	_ = cw.Write(header)
	start := 0
	if hasHeader {
		start = 1
	}
	for r := start; r < len(rows); r++ {
		rec := rows[r]
		if len(rec) != width {
			cw.Flush()
			_ = f.Close()
			cleanup()
			return "", nil, fmt.Errorf("csv row %d: expected %d columns, got %d", r+1, width, len(rec))
		}
		lbl, lerr := normalizeSysLabelValue(rec[labelIdx], labelMap)
		if lerr != nil {
			cw.Flush()
			_ = f.Close()
			cleanup()
			return "", nil, fmt.Errorf("csv row %d: %w", r+1, lerr)
		}
		out := make([]string, 0, nn.V2InDim+1)
		for _, c := range featCols {
			out = append(out, strings.TrimSpace(rec[c]))
		}
		out = append(out, fmt.Sprint(lbl))
		_ = cw.Write(out)
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		_ = f.Close()
		cleanup()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return f.Name(), cleanup, nil
}

type normalizedSysSample struct {
	Features []float64 `json:"features"`
	Label    any       `json:"label"`
}

func normalizeSysJSON(raw []byte, format, labelCol string, labelMap map[string]int) (string, func(), error) {
	var recs []map[string]json.RawMessage
	if format == nn.DatasetFormatJSON {
		if err := json.Unmarshal(raw, &recs); err != nil {
			return "", nil, fmt.Errorf("decode json dataset: %w", err)
		}
	} else {
		lineNo := 0
		for _, line := range bytes.Split(raw, []byte("\n")) {
			lineNo++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				continue
			}
			var rec map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &rec); err != nil {
				return "", nil, fmt.Errorf("jsonl line %d: %w", lineNo, err)
			}
			recs = append(recs, rec)
		}
	}
	if len(recs) == 0 {
		return "", nil, fmt.Errorf("dataset is empty")
	}
	labelKey := labelCol
	if labelKey == "" {
		labelKey = "label"
	}
	f, err := os.CreateTemp("", "syn4ps3-sys-ds-*.jsonl")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.Remove(f.Name()) }
	fail := func(err error) (string, func(), error) {
		_ = f.Close()
		cleanup()
		return "", nil, err
	}
	for i, rec := range recs {
		var feats []float64
		if fr, ok := rec["features"]; ok {
			if err := json.Unmarshal(fr, &feats); err != nil {
				return fail(fmt.Errorf("record %d features: %w", i, err))
			}
		} else {
			feats = make([]float64, nn.V2InDim)
			for j := 0; j < nn.V2InDim; j++ {
				key := "f" + strconv.Itoa(j)
				fr, ok := rec[key]
				if !ok {
					return fail(fmt.Errorf("record %d: missing feature %q", i, key))
				}
				if err := json.Unmarshal(fr, &feats[j]); err != nil {
					return fail(fmt.Errorf("record %d feature %q: %w", i, key, err))
				}
			}
		}
		if len(feats) != nn.V2InDim {
			return fail(fmt.Errorf("record %d: expected %d features, got %d", i, nn.V2InDim, len(feats)))
		}
		lr, ok := rec[labelKey]
		if !ok {
			return fail(fmt.Errorf("record %d: missing label field %q", i, labelKey))
		}
		var lbl any
		tr := bytes.TrimSpace(lr)
		if len(tr) > 0 && tr[0] == '"' {
			var s string
			if err := json.Unmarshal(tr, &s); err != nil {
				return fail(fmt.Errorf("record %d label: %w", i, err))
			}
			nv, lerr := normalizeSysLabelValue(s, labelMap)
			if lerr != nil {
				return fail(fmt.Errorf("record %d: %w", i, lerr))
			}
			lbl = nv
		} else {
			var n int
			if err := json.Unmarshal(tr, &n); err != nil {
				return fail(fmt.Errorf("record %d label: %w", i, err))
			}
			lbl = n
		}
		line, err := json.Marshal(normalizedSysSample{Features: feats, Label: lbl})
		if err != nil {
			return fail(err)
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			return fail(err)
		}
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return f.Name(), cleanup, nil
}

func cmdSysTrain(args []string) error {
	fs := flag.NewFlagSet("sys-train", flag.ContinueOnError)
	seed := fs.Int64("seed", 2026, "deterministic RNG seed")
	epochs := fs.Int("epochs", 200, "training epochs")
	datasetPath := fs.String("dataset", "", "optional BYO labeled sys dataset (JSON, JSONL, or CSV, 64 features)")
	format := fs.String("format", nn.DatasetFormatAuto, "dataset format: auto, json, jsonl, or csv")
	scale := fs.String("scale", nn.ScaleAuto, "feature scaling mode: auto, none, maxabs, minmax, or zscore")
	splitRatio := fs.Float64("split", 0.8, "stratified train split ratio in (0, 1] when --dataset is set")
	labelCol := fs.String("label-col", "", "optional label column name or index for --dataset")
	labelMap := fs.String("label-map", "", "optional comma-separated src=dst label remapping (dst = sys class name or 0..7)")
	outWeights := fs.String("out-weights", "testdata/v2_sys_model.json", "output quantized sys model JSON")
	outSamples := fs.String("out-samples", "", "optional output 8-class eval samples JSON")
	outScaler := fs.String("out-scaler", "", "optional output path for fitted feature Scaler JSON")
	asJSON := fs.Bool("json", false, "output JSON summary")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *epochs < 0 {
		return errUsage("--epochs must be >= 0")
	}
	if *outScaler != "" && *datasetPath == "" {
		return errUsage("--out-scaler requires --dataset")
	}
	lmap, err := parseLabelMap(*labelMap)
	if err != nil {
		return errUsage("%v", err)
	}

	var (
		rep nn.V2TrainReport
		sc  *nn.Scaler
	)
	if *datasetPath != "" {
		normPath, cleanup, err := normalizeSysDataset(*datasetPath, *format, *labelCol, lmap)
		if err != nil {
			return err
		}
		defer cleanup()
		opts := nn.DatasetOptions{Format: *format, Scale: *scale}
		if len(lmap) == 0 {
			opts.Labels = append([]string(nil), nn.SysClassNames[:]...)
		}
		// Temp normalized datasets have a .csv/.jsonl extension; match explicit format to it.
		if normPath != *datasetPath {
			if strings.HasSuffix(normPath, ".csv") {
				opts.Format = nn.DatasetFormatCSV
			} else {
				opts.Format = nn.DatasetFormatJSONL
			}
		}
		samples, fitted, lErr := nn.LoadV2Dataset(normPath, opts)
		if lErr != nil {
			return lErr
		}
		sc = &fitted
		trainSet, testSet, sErr := nn.SplitV2Dataset(samples, *splitRatio, *seed)
		if sErr != nil {
			return errUsage("%v", sErr)
		}
		rep, err = nn.TrainV2OnDataset(*seed, *epochs, trainSet, testSet)
		if err != nil {
			return err
		}
	} else {
		_, rep, err = nn.TrainV2SysModel(*seed, *epochs)
		if err != nil {
			return err
		}
	}
	if err := rep.Model.SaveJSON(*outWeights); err != nil {
		return err
	}
	if *outSamples != "" {
		if err := nn.SaveV2SamplesJSON(*outSamples, rep.EvalSubset); err != nil {
			return err
		}
	}
	if *outScaler != "" && sc != nil {
		if err := sc.SaveJSON(*outScaler); err != nil {
			return err
		}
	}

	if *asJSON {
		out := struct {
			Seed          int64   `json:"seed"`
			Epochs        int     `json:"epochs"`
			TrainSamples  int     `json:"train_samples"`
			TestSamples   int     `json:"test_samples"`
			FloatAccuracy float64 `json:"float_accuracy"`
			QuantAccuracy float64 `json:"quant_accuracy"`
			Shift1        uint32  `json:"shift1"`
			Shift2        uint32  `json:"shift2"`
			Shift3        uint32  `json:"shift3"`
			Flags         uint32  `json:"flags"`
			OutWeights    string  `json:"out_weights"`
			OutSamples    string  `json:"out_samples,omitempty"`
			OutScaler     string  `json:"out_scaler,omitempty"`
			Dataset       string  `json:"dataset,omitempty"`
		}{
			Seed: *seed, Epochs: *epochs,
			TrainSamples: rep.TrainSamples, TestSamples: rep.TestSamples,
			FloatAccuracy: rep.FloatAccuracy, QuantAccuracy: rep.QuantAccuracy,
			Shift1: rep.Model.Shift1, Shift2: rep.Model.Shift2, Shift3: rep.Model.Shift3,
			Flags:      rep.Model.Flags,
			OutWeights: *outWeights, OutSamples: *outSamples, OutScaler: *outScaler,
			Dataset: *datasetPath,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("trained sys 64->32->16->8 residual GELU MLP (seed=%d epochs=%d train=%d test=%d)\n",
		*seed, *epochs, rep.TrainSamples, rep.TestSamples)
	fmt.Printf("accuracy: float=%.2f%% quantized_int8=%.2f%% (shifts=%d,%d,%d flags=0x%x)\n",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3, rep.Model.Flags)
	fmt.Printf("wrote %s\n", *outWeights)
	return nil
}

func isHighConfSysAlert(ev synbpf.SysEvent, confThreshold uint8) bool {
	if ev.Action == synbpf.SysActAuditAllow {
		return false
	}
	return ev.Confidence >= confThreshold
}

func printSysEventJSON(enc *json.Encoder, ev synbpf.SysEvent) error {
	return enc.Encode(ev)
}

func printSysEventJSONWithWorkload(enc *json.Encoder, ev synbpf.SysEvent, meta *sysmeta.WorkloadMeta) error {
	return printSysEventJSONRich(enc, ev, meta, nil, false)
}

// printSysEventJSONRich encodes ev as JSON, optionally attaching workload
// metadata and/or process-tree lineage.
func printSysEventJSONRich(enc *json.Encoder, ev synbpf.SysEvent, meta *sysmeta.WorkloadMeta, lineage []sysmeta.ProcessAncestor, includeLineage bool) error {
	if meta == nil && !includeLineage {
		return enc.Encode(ev)
	}
	if includeLineage {
		rec := struct {
			synbpf.SysEvent
			Workload *sysmeta.WorkloadMeta     `json:"workload,omitempty"`
			Lineage  []sysmeta.ProcessAncestor `json:"lineage,omitempty"`
		}{SysEvent: ev, Workload: meta, Lineage: lineage}
		return enc.Encode(rec)
	}
	rec := struct {
		synbpf.SysEvent
		Workload *sysmeta.WorkloadMeta `json:"workload,omitempty"`
	}{SysEvent: ev, Workload: meta}
	return enc.Encode(rec)
}

// sysModelSlotFlags collects repeatable --model-slot <id>=<path> flags.
type sysModelSlotFlags []string

func (s *sysModelSlotFlags) String() string { return strings.Join(*s, ",") }

func (s *sysModelSlotFlags) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func parseSysModelSlotSpecs(specs []string) ([]struct {
	id   uint8
	path string
}, error) {
	out := make([]struct {
		id   uint8
		path string
	}, 0, len(specs))
	seen := make(map[uint8]bool, len(specs))
	for _, raw := range specs {
		entry := strings.TrimSpace(raw)
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 || eq == len(entry)-1 {
			return nil, fmt.Errorf("invalid --model-slot %q (want <id>=<path>)", raw)
		}
		id, err := strconv.ParseUint(strings.TrimSpace(entry[:eq]), 10, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid --model-slot id in %q: %w", raw, err)
		}
		if id == 0 || id >= uint64(synbpf.SysMaxModels) {
			return nil, fmt.Errorf("--model-slot id %d out of range [1..%d]", id, synbpf.SysMaxModels-1)
		}
		if seen[uint8(id)] {
			return nil, fmt.Errorf("duplicate --model-slot id %d", id)
		}
		seen[uint8(id)] = true
		out = append(out, struct {
			id   uint8
			path string
		}{id: uint8(id), path: strings.TrimSpace(entry[eq+1:])})
	}
	return out, nil
}

func parseSysAlertFormat(s string) (string, error) {
	switch s {
	case "json", "ocsf", "ecs":
		return s, nil
	default:
		return "", fmt.Errorf("unsupported --alert-format %q (use json, ocsf, or ecs)", s)
	}
}

func parseSysAlertSinkFormat(s string) (string, error) {
	switch s {
	case "webhook", "elastic-bulk", "otlp":
		return s, nil
	default:
		return "", fmt.Errorf("unsupported --alert-sink-format %q (use webhook, elastic-bulk, or otlp)", s)
	}
}

// encodeSysAlertLine renders ev into buf using the selected alert format.
func encodeSysAlertLine(buf *bytes.Buffer, format string, ev synbpf.SysEvent, node string, meta *sysmeta.WorkloadMeta, lineage []sysmeta.ProcessAncestor, withLineage bool) error {
	enc := json.NewEncoder(buf)
	if format == "json" {
		return printSysEventJSONRich(enc, ev, meta, lineage, withLineage)
	}
	return encodeSysAlertEvent(enc, format, ev, node, meta, withLineage)
}

// buildSysAlertInput assembles the OCSF/ECS AlertInput for a sys event.
func buildSysAlertInput(ev synbpf.SysEvent, node string, meta *sysmeta.WorkloadMeta, withLineage bool) sysmeta.AlertInput {
	var lineage []sysmeta.ProcessAncestor
	if withLineage {
		lineage = sysmeta.ResolveProcessLineage(ev.PID, 6)
	}
	return sysmeta.AlertInput{
		Timestamp:      sysmeta.KtimeToWallTime(ev.TimestampNS),
		Node:           node,
		TGID:           ev.TGID,
		PID:            ev.PID,
		PPID:           ev.PPID,
		UID:            ev.UID,
		EUID:           ev.EUID,
		Comm:           ev.Comm,
		PathHint:       ev.PathHint,
		HookName:       ev.HookName,
		ActionName:     ev.ActionName,
		PredClass:      ev.PredName,
		ModelID:        ev.ModelID,
		ActiveSlot:     ev.ActiveSlot,
		Confidence:     ev.Confidence,
		EnforceApplied: ev.EnforceApplied != 0,
		PeerIP:         ev.PeerIP,
		PeerPort:       ev.PeerPort,
		CgroupID:       ev.CgroupID,
		Workload:       meta,
		Lineage:        lineage,
	}
}

// encodeSysAlertEvent renders ev in the selected alert format.
func encodeSysAlertEvent(enc *json.Encoder, format string, ev synbpf.SysEvent, node string, meta *sysmeta.WorkloadMeta, withLineage bool) error {
	switch format {
	case "ocsf", "ecs":
		in := buildSysAlertInput(ev, node, meta, withLineage)
		if format == "ocsf" {
			return enc.Encode(sysmeta.FormatOCSFDetectionFinding(in))
		}
		return enc.Encode(sysmeta.FormatECSAlert(in))
	default:
		return printSysEventJSONRich(enc, ev, meta, nil, false)
	}
}

// decodeV2ModelRawCmd decodes the exact 2,928-byte little-endian v2_model layout.
func decodeV2ModelRawCmd(raw []byte) (nn.V2Model, error) {
	if len(raw) != synbpf.V2ModelRawSize {
		return nn.V2Model{}, fmt.Errorf("raw v2_model must be %d bytes, got %d", synbpf.V2ModelRawSize, len(raw))
	}
	var m nn.V2Model
	off := 0
	for h := range nn.V2H1Dim {
		for i := range wire.V2InDim {
			m.W1[h][i] = int8(raw[off])
			off++
		}
	}
	for h := range nn.V2H1Dim {
		m.B1[h] = int32(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
	}
	for j := range nn.V2H2Dim {
		for h := range nn.V2H1Dim {
			m.W2[j][h] = int8(raw[off])
			off++
		}
	}
	for j := range nn.V2H2Dim {
		m.B2[j] = int32(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
	}
	for o := range wire.V2OutDim {
		for j := range nn.V2H2Dim {
			m.W3[o][j] = int8(raw[off])
			off++
		}
	}
	for o := range wire.V2OutDim {
		m.B3[o] = int32(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
	}
	m.Shift1 = binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	m.Shift2 = binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	m.Shift3 = binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	m.Flags = binary.LittleEndian.Uint32(raw[off : off+4])
	if err := m.Validate(); err != nil {
		return nn.V2Model{}, err
	}
	return m, nil
}

// encodeV2ModelRawCmd serializes m into the exact 2,928-byte little-endian v2_model layout.
func encodeV2ModelRawCmd(m nn.V2Model) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, synbpf.V2ModelRawSize)
	for h := range nn.V2H1Dim {
		for i := range wire.V2InDim {
			out = append(out, byte(m.W1[h][i]))
		}
	}
	var tmp [4]byte
	putU32 := func(v uint32) {
		binary.LittleEndian.PutUint32(tmp[:], v)
		out = append(out, tmp[:]...)
	}
	for h := range nn.V2H1Dim {
		putU32(uint32(m.B1[h]))
	}
	for j := range nn.V2H2Dim {
		for h := range nn.V2H1Dim {
			out = append(out, byte(m.W2[j][h]))
		}
	}
	for j := range nn.V2H2Dim {
		putU32(uint32(m.B2[j]))
	}
	for o := range wire.V2OutDim {
		for j := range nn.V2H2Dim {
			out = append(out, byte(m.W3[o][j]))
		}
	}
	for o := range wire.V2OutDim {
		putU32(uint32(m.B3[o]))
	}
	putU32(m.Shift1)
	putU32(m.Shift2)
	putU32(m.Shift3)
	putU32(m.Flags)
	if len(out) != synbpf.V2ModelRawSize {
		return nil, fmt.Errorf("encoded v2_model size %d != %d", len(out), synbpf.V2ModelRawSize)
	}
	return out, nil
}

// loadSysModelFile loads a sys model from a JSON, raw 2,928-byte, or SYNS
// signed file. When pubPathOrHex is non-empty the payload must be a valid SYNS
// envelope signed by that Ed25519 public key (fail-closed). It returns the
// decoded model, the SHA-256 digest of the inner payload, and whether the
// envelope was signed.
func loadSysModelFile(path, pubPathOrHex string, minEpoch uint64) (nn.V2Model, string, bool, uint64, error) {
	var pub ed25519.PublicKey
	if strings.TrimSpace(pubPathOrHex) != "" {
		var err error
		pub, err = nn.LoadEd25519PublicKey(pubPathOrHex)
		if err != nil {
			return nn.V2Model{}, "", false, 0, fmt.Errorf("load sys model pubkey: %w", err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nn.V2Model{}, "", false, 0, fmt.Errorf("read sys model %s: %w", path, err)
	}
	payload, signed, epoch, sha, err := nn.UnwrapSysModelPayloadWithEpoch(data, pub, minEpoch)
	if err != nil {
		return nn.V2Model{}, "", false, 0, err
	}
	var m nn.V2Model
	trimmed := bytes.TrimSpace(payload)
	if len(payload) == synbpf.V2ModelRawSize {
		m, err = decodeV2ModelRawCmd(payload)
	} else if strings.HasPrefix(string(trimmed), "{") {
		if jsonErr := json.Unmarshal(payload, &m); jsonErr != nil {
			return nn.V2Model{}, "", false, 0, fmt.Errorf("decode sys model %s: %w", path, jsonErr)
		}
		err = m.Validate()
	} else {
		_, err = decodeV2ModelRawCmd(payload)
		if err == nil {
			err = fmt.Errorf("unexpected sys model layout in %s", path)
		}
	}
	if err != nil {
		return nn.V2Model{}, "", false, 0, fmt.Errorf("validate sys model %s: %w", path, err)
	}
	return m, sha, signed, epoch, nil
}

func formatSysEventLine(ev synbpf.SysEvent) string {
	return fmt.Sprintf("ts=%d tgid=%d pid=%d ppid=%d uid=%d euid=%d cgroup=%d comm=%q hook=%s action=%s model=%d slot=%d class=%s conf=%d path=%q peer=%s:%d",
		ev.TimestampNS, ev.TGID, ev.PID, ev.PPID, ev.UID, ev.EUID, ev.CgroupID,
		ev.Comm, ev.HookName, ev.ActionName, ev.ModelID, ev.ActiveSlot,
		ev.PredName, ev.Confidence, ev.PathHint, ev.PeerIP, ev.PeerPort)
}

// mergePodPolicyAnnotation overlays a parsed Kubernetes pod policy annotation
// onto the base cgroup policy defaults.
func mergePodPolicyAnnotation(base synbpf.SysCgroupPolicy, ann sysmeta.PodPolicyAnnotation) (synbpf.SysCgroupPolicy, error) {
	pol := base
	if ann.HasModelSlot {
		if ann.ModelSlot >= synbpf.SysMaxModels {
			return base, fmt.Errorf("model slot %d out of range [0..%d]", ann.ModelSlot, synbpf.SysMaxModels-1)
		}
		pol.ModelID = ann.ModelSlot
	}
	if ann.Enforce != "" {
		m, _, err := parseSysEnforceCLI(ann.Enforce)
		if err != nil {
			return base, err
		}
		pol.EnforceMode = m
	}
	if ann.HasConfThreshold {
		pol.ConfThreshold = ann.ConfThreshold
	}
	if ann.HasPolicyMask {
		pol.PolicyMask = ann.PolicyMask
	}
	return pol, nil
}

func cmdSysServe(args []string) error {
	fs := flag.NewFlagSet("sys-serve", flag.ContinueOnError)
	weights := fs.String("weights", "testdata/v2_sys_model.json", "path to sys model JSON/raw/SYNS (required)")
	enforce := fs.String("enforce", "audit", "enforcement mode: audit, lsm, signal-stop, or signal-kill")
	policyMask := fs.String("policy-mask", "0xFE", "bitmask of pred_class (0..7) subject to enforcement (default 0xFE = classes 1..7)")
	confThreshold := fs.Uint("conf-threshold", 220, "minimum Softmax confidence (0..255) for alert/enforcement")
	evalStride := fs.Uint("eval-stride", 1, "evaluate model every N interesting host events (1..255)")
	auditAll := fs.Bool("audit-all", false, "emit ringbuf event for every evaluated hook, not just alerts")
	recordFeatures := fs.Bool("record-features", false, "set SysFlagRecordFeatures to emit sample ringbuf events (disables fast-filter)")
	fastFilter := fs.Bool("fast-filter", true, "enable the two-stage fast pre-filter in BPF (auto-disabled with --record-features or --audit-all)")
	quarantineTTL := fs.Duration("quarantine-ttl", 5*time.Minute, "TTL for sys<->XDP peer quarantine entries")
	cgroupRoot := fs.String("cgroup-root", "/sys/fs/cgroup", "cgroup v2 root used for workload metadata enrichment")
	k8sPodMeta := fs.String("k8s-pod-meta", "", "optional Kubernetes pod metadata JSON path for workload enrichment")
	sysModelPubkey := fs.String("sys-model-pubkey", "", "optional Ed25519 public key (path or hex) enforcing fail-closed SYNS model verification")
	noLSM := fs.Bool("no-lsm", false, "do not attach BPF LSM hooks (tracepoint/fentry only)")
	scopeCgroup := fs.String("scope-cgroup", "", "optional cgroup v2 path limiting enforcement scope")
	allowPID := fs.String("allow-pid", "", "optional comma-separated PID allowlist")
	allowCgroup := fs.String("allow-cgroup", "", "optional comma-separated cgroup IDs or /sys/fs/cgroup/... paths")
	allowComm := fs.String("allow-comm", "", "optional comma-separated comm allowlist")
	allowBinary := fs.String("allow-binary", "", "optional comma-separated executable paths to allowlist by (dev,inode)")
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	metricsListen := fs.String("metrics-listen", "", "optional Prometheus /metrics listen address (e.g. 127.0.0.1:9110)")
	nodeName := fs.String("node-name", "", "node label for Prometheus metrics (default hostname)")
	xdpPinDir := fs.String("xdp-pin-dir", "", "optional pinned XDP v2 dir for bidirectional sys<->XDP quarantine")
	asJSON := fs.Bool("json", false, "output NDJSON events")
	alertFormat := fs.String("alert-format", "json", "alert output format: json, ocsf, or ecs")
	lineage := fs.Bool("lineage", false, "include process-tree lineage in alert output (auto-enabled for ocsf/ecs)")
	k8sAuto := fs.Bool("k8s-auto", false, "automatically poll in-cluster Kubernetes pod metadata into the resolver")
	autopilotFlag := fs.Bool("autopilot", false, "enable staged per-cgroup audit->LSM promotion autopilot")
	autopilotSoak := fs.Duration("autopilot-soak", 24*time.Hour, "clean soak duration before promoting a cgroup to LSM")
	autopilotMaxDeny := fs.Uint64("autopilot-max-deny", 5, "per-cgroup LSM deny delta that triggers automatic revert to audit")
	autopilotStateFile := fs.String("autopilot-state-file", "", "optional JSON file persisting autopilot soak/promoted/reverted state across restarts")
	alertSinkURL := fs.String("alert-sink-url", "", "optional HTTP/HTTPS endpoint for durable non-blocking alert delivery")
	alertSinkFormat := fs.String("alert-sink-format", "webhook", "alert sink wire format: webhook, elastic-bulk, or otlp")
	alertSinkIndex := fs.String("alert-sink-index", "syn4ps3-sys-alerts", "Elastic index name for --alert-sink-format elastic-bulk")
	alertSinkAuthEnv := fs.String("alert-sink-auth-env", "", "environment variable name holding the sink Authorization header value")
	alertSpoolDir := fs.String("alert-spool-dir", "", "optional directory for durable bounded NDJSON disk spool (spool.ndjson)")
	alertSpoolMaxBytes := fs.Int64("alert-spool-max-bytes", 16<<20, "maximum disk spool size in bytes")
	alertSinkCA := fs.String("alert-sink-ca", "", "optional PEM CA certificate path for HTTPS alert sink")
	alertSinkCert := fs.String("alert-sink-cert", "", "optional PEM client certificate path for mTLS alert sink")
	alertSinkKey := fs.String("alert-sink-key", "", "optional PEM client private key path for mTLS alert sink")
	alertSinkInsecure := fs.Bool("alert-sink-insecure-skip-verify", false, "skip TLS server certificate verification for alert sink (testing only)")
	minEpoch := fs.Uint64("min-epoch", 0, "minimum accepted SYNS v2 anti-rollback epoch for the sys model")
	var modelSlotSpecs sysModelSlotFlags
	fs.Var(&modelSlotSpecs, "model-slot", "additional model slot <id>=<path> (id 1..3; repeatable)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if (strings.TrimSpace(*alertSinkCert) == "") != (strings.TrimSpace(*alertSinkKey) == "") {
		return errUsage("--alert-sink-cert and --alert-sink-key must be set together")
	}
	format, err := parseSysAlertFormat(*alertFormat)
	if err != nil {
		return errUsage("%v", err)
	}
	sinkFormat, err := parseSysAlertSinkFormat(*alertSinkFormat)
	if err != nil {
		return errUsage("%v", err)
	}
	if *autopilotFlag && *autopilotSoak <= 0 {
		return errUsage("--autopilot-soak must be > 0 when --autopilot is set")
	}
	if *alertSpoolMaxBytes <= 0 {
		return errUsage("--alert-spool-max-bytes must be > 0")
	}
	withLineage := *lineage || format != "json"
	slots, err := parseSysModelSlotSpecs(modelSlotSpecs)
	if err != nil {
		return errUsage("%v", err)
	}
	mode, enforceStr, err := parseSysEnforceCLI(*enforce)
	if err != nil {
		return errUsage("%v", err)
	}
	if *confThreshold > 255 {
		return errUsage("--conf-threshold %d out of range [0..255]", *confThreshold)
	}
	if *evalStride == 0 || *evalStride > 255 {
		return errUsage("--eval-stride %d out of range [1..255]", *evalStride)
	}
	if *quarantineTTL <= 0 {
		return errUsage("--quarantine-ttl must be > 0")
	}
	mask, err := parseMask32CLI(*policyMask)
	if err != nil {
		return errUsage("--policy-mask: %v", err)
	}
	if mode == synbpf.SysEnforceLSM && *noLSM {
		return errUsage("--no-lsm conflicts with --enforce lsm")
	}
	allowPIDs, err := parseUint32ListCLI(*allowPID)
	if err != nil {
		return errUsage("--allow-pid: %v", err)
	}
	allowCgroups, err := parseCgroupListCLI(*allowCgroup)
	if err != nil {
		return errUsage("--allow-cgroup: %v", err)
	}
	allowComms := parseCommListCLI(*allowComm)
	allowInodes, err := parseBinaryInodeListCLI(*allowBinary)
	if err != nil {
		return errUsage("--allow-binary: %v", err)
	}

	var scopeID uint64
	if strings.TrimSpace(*scopeCgroup) != "" {
		scopeID, err = synbpf.ResolveCgroupID(*scopeCgroup)
		if err != nil {
			return err
		}
	}

	model, modelSHA, modelSigned, modelEpoch, err := loadSysModelFile(*weights, *sysModelPubkey, *minEpoch)
	if err != nil {
		return err
	}
	models := map[uint8]nn.V2Model{0: model}
	for _, slot := range slots {
		sm, sha, _, _, serr := loadSysModelFile(slot.path, *sysModelPubkey, *minEpoch)
		if serr != nil {
			return fmt.Errorf("--model-slot %d: %w", slot.id, serr)
		}
		models[slot.id] = sm
		fmt.Printf("loaded sys model slot=%d path=%s model_sha256=%s\n", slot.id, slot.path, sha)
	}
	var sink *sysmeta.AlertSink
	if *alertSinkURL != "" {
		authHeader := ""
		if *alertSinkAuthEnv != "" {
			authHeader = os.Getenv(*alertSinkAuthEnv)
		}
		var serr error
		sink, serr = sysmeta.NewAlertSink(sysmeta.AlertSinkConfig{
			URL:                   *alertSinkURL,
			Format:                sinkFormat,
			IndexName:             *alertSinkIndex,
			AuthHeader:            authHeader,
			SpoolDir:              *alertSpoolDir,
			SpoolMaxBytes:         *alertSpoolMaxBytes,
			CACertFile:            *alertSinkCA,
			ClientCertFile:        *alertSinkCert,
			ClientKeyFile:         *alertSinkKey,
			TLSInsecureSkipVerify: *alertSinkInsecure,
		})
		if serr != nil {
			return errUsage("--alert-sink: %v", serr)
		}
		defer func() {
			if cerr := sink.Close(); cerr != nil {
				fmt.Fprintf(os.Stderr, "alert sink close warning: %v\n", cerr)
			}
		}()
	}
	ctrl := synbpf.SysCtrl{
		PolicyMask:    mask,
		ScopeCgroupID: scopeID,
		EnforceMode:   mode,
		EvalStride:    uint8(*evalStride),
		ConfThreshold: uint8(*confThreshold),
		ActiveModelID: 0,
	}
	if *auditAll {
		ctrl.Flags |= synbpf.SysFlagAuditAll
	}
	if *recordFeatures {
		ctrl.Flags |= synbpf.SysFlagRecordFeatures
	}
	useFastFilter := *fastFilter && !*auditAll && !*recordFeatures
	runner, err := synbpf.LoadAndAttachSys(synbpf.SysLoadOptions{
		PinDir:       *pinDir,
		Models:       models,
		Ctrl:         ctrl,
		EnableLSM:    !*noLSM,
		RequireLSM:   mode == synbpf.SysEnforceLSM,
		FastFilter:   useFastFilter,
		AllowPIDs:    allowPIDs,
		AllowCgroups: allowCgroups,
		AllowComms:   allowComms,
		AllowInodes:  allowInodes,
	})
	if err != nil {
		return err
	}
	defer func() {
		if !*asJSON {
			if st, err := runner.Stats(); err == nil {
				fmt.Printf("final sys stats: events=%d evals=%d alerts=%d lsm_deny=%d sig_stop=%d sig_kill=%d allowlist_skip=%d ring_emit=%d ring_drop=%d fast_filter_skip=%d xdp_peer_taint=%d err=%d\n",
					st.EventsTotal, st.EvalCount, st.AlertCount, st.LSMDeny, st.SigStop, st.SigKill, st.AllowlistSkip, st.RingEmit, st.RingDrop, st.FastFilterSkip, st.XDPPeerTaint, st.Err)
			}
		}
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if sink != nil {
		sink.Start(ctx)
	}

	node := strings.TrimSpace(*nodeName)
	if node == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			node = h
		} else {
			node = "localhost"
		}
	}
	var (
		policyMu        sync.Mutex
		managedPolicies = make(map[uint64]synbpf.SysCgroupPolicy)
	)
	isGitOpsManaged := func(cgID uint64) bool {
		policyMu.Lock()
		_, ok := managedPolicies[cgID]
		policyMu.Unlock()
		return ok
	}

	var ap *sysmeta.Autopilot
	if *autopilotFlag {
		ap = sysmeta.NewAutopilot(sysmeta.AutopilotConfig{
			SoakWindow:      *autopilotSoak,
			MaxDenySpike:    *autopilotMaxDeny,
			PerCgroupDenies: true,
			StatePath:       strings.TrimSpace(*autopilotStateFile),
			IsManagedCgroup: isGitOpsManaged,
			OnPromoteInodes: func(cgroupID uint64, binaries []string, inodes []sysmeta.AutopilotInodeRef) error {
				for _, ref := range inodes {
					if ref.Ino == 0 {
						continue
					}
					key := synbpf.SysInodeKey{Dev: ref.Dev, Ino: ref.Ino}
					if aerr := synbpf.AddSysAllowInodePinned(*pinDir, key); aerr != nil {
						fmt.Fprintf(os.Stderr, "autopilot allow-inode warning for %s: %v\n", ref.Path, aerr)
					}
				}
				if len(inodes) == 0 {
					for _, bin := range binaries {
						key, kerr := synbpf.ResolveBinaryInode(bin)
						if kerr != nil {
							fmt.Fprintf(os.Stderr, "autopilot allow-inode warning for %s: %v\n", bin, kerr)
							continue
						}
						if aerr := synbpf.AddSysAllowInodePinned(*pinDir, key); aerr != nil {
							fmt.Fprintf(os.Stderr, "autopilot allow-inode warning for %s: %v\n", bin, aerr)
						}
					}
				}
				if err := synbpf.SetCgroupPolicyPinned(*pinDir, cgroupID, synbpf.SysCgroupPolicy{
					ModelID:       0,
					EnforceMode:   synbpf.SysEnforceLSM,
					ConfThreshold: uint8(*confThreshold),
					PolicyMask:    mask,
				}); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "autopilot promoted cgroup=%d to LSM (inodes=%d binaries=%d)\n", cgroupID, len(inodes), len(binaries))
				return nil
			},
			OnRevert: func(cgroupID uint64, denyDelta uint64) error {
				if err := synbpf.SetCgroupPolicyPinned(*pinDir, cgroupID, synbpf.SysCgroupPolicy{
					ModelID:       0,
					EnforceMode:   synbpf.SysEnforceAudit,
					ConfThreshold: uint8(*confThreshold),
					PolicyMask:    mask,
				}); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "autopilot reverted cgroup=%d to audit (deny_delta=%d)\n", cgroupID, denyDelta)
				return nil
			},
		})
		if err := ap.LoadState(); err != nil {
			fmt.Fprintf(os.Stderr, "autopilot load state warning: %v\n", err)
		} else {
			reapplied, rerrs := ap.ReapplyPromoted()
			if len(reapplied) > 0 {
				fmt.Fprintf(os.Stderr, "autopilot restored %d promoted cgroup(s) from %s\n", len(reapplied), strings.TrimSpace(*autopilotStateFile))
			}
			for _, rerr := range rerrs {
				fmt.Fprintf(os.Stderr, "autopilot restore warning: %v\n", rerr)
			}
		}
		defer func() {
			if serr := ap.SaveState(); serr != nil {
				fmt.Fprintf(os.Stderr, "autopilot save state warning: %v\n", serr)
			}
		}()
		tickInterval := *autopilotSoak / 4
		if tickInterval > time.Second {
			tickInterval = time.Second
		}
		if tickInterval < 100*time.Millisecond {
			tickInterval = 100 * time.Millisecond
		}
		go func() {
			ticker := time.NewTicker(tickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ticker.C:
					ap.Tick(now, 0)
				}
			}
		}()
	}

	resolver := sysmeta.NewResolver(*cgroupRoot, *k8sPodMeta, 5*time.Second)
	var k8sWatcher *sysmeta.K8sPodWatcher
	if *k8sAuto {
		watcher, werr := sysmeta.NewInClusterK8sPodWatcher(resolver, node, 15*time.Second)
		if werr != nil {
			fmt.Fprintf(os.Stderr, "k8s-auto warning: in-cluster pod watcher disabled: %v\n", werr)
		} else {
			k8sWatcher = watcher
			var lastSyncErr string
			watcher.SetOnSyncError(func(err error) {
				msg := err.Error()
				if msg != lastSyncErr {
					lastSyncErr = msg
					fmt.Fprintf(os.Stderr, "k8s-auto sync error: %v\n", err)
				}
			})
			basePolicy := synbpf.SysCgroupPolicy{
				ModelID:       0,
				EnforceMode:   mode,
				ConfThreshold: uint8(*confThreshold),
				PolicyMask:    mask,
			}
			watcher.SetOnPolicySync(func(active map[uint64]sysmeta.PodCgroupPolicyUpdate) {
				policyMu.Lock()
				defer policyMu.Unlock()
				for cgID, upd := range active {
					pol, merr := mergePodPolicyAnnotation(basePolicy, upd.Policy)
					if merr != nil {
						fmt.Fprintf(os.Stderr, "k8s gitops policy warning cgroup=%d pod=%s/%s: %v\n", cgID, upd.Namespace, upd.PodName, merr)
						continue
					}
					if prev, ok := managedPolicies[cgID]; ok && prev == pol {
						continue
					}
					if serr := synbpf.SetCgroupPolicyPinned(*pinDir, cgID, pol); serr != nil {
						fmt.Fprintf(os.Stderr, "k8s gitops policy warning cgroup=%d pod=%s/%s: %v\n", cgID, upd.Namespace, upd.PodName, serr)
						continue
					}
					managedPolicies[cgID] = pol
					fmt.Fprintf(os.Stderr, "k8s gitops policy applied cgroup=%d pod=%s/%s model_id=%d enforce=%s\n",
						cgID, upd.Namespace, upd.PodName, pol.ModelID, synbpf.SysEnforceModeName(pol.EnforceMode))
				}
				for cgID := range managedPolicies {
					if _, still := active[cgID]; still {
						continue
					}
					if rerr := synbpf.RemoveCgroupPolicyPinned(*pinDir, cgID); rerr != nil {
						fmt.Fprintf(os.Stderr, "k8s gitops policy remove warning cgroup=%d: %v\n", cgID, rerr)
						continue
					}
					delete(managedPolicies, cgID)
					fmt.Fprintf(os.Stderr, "k8s gitops policy removed cgroup=%d\n", cgID)
				}
			})
			go watcher.Start(ctx)
		}
	}

	exporter := (*metrics.Server)(nil)
	if *metricsListen != "" {
		msrv, err := metrics.Start(ctx, *metricsListen, func() (metrics.Snapshot, error) {
			st, err := runner.Stats()
			if err != nil {
				return metrics.Snapshot{}, err
			}
			snap := metrics.Snapshot{Node: node, Mode: "sys-" + enforceStr, Sys: &st}
			if sink != nil {
				ss := sink.Stats()
				snap.SysSinkDelivered = ss.Delivered
				snap.SysSinkSpooled = ss.Spooled
				snap.SysSinkErrors = ss.Errors
			}
			if ap != nil {
				snap.SysAutopilotPromotions = ap.Promotions()
				snap.SysAutopilotReversions = ap.Reversions()
			}
			if k8sWatcher != nil {
				snap.SysK8sSyncErrors = k8sWatcher.SyncErrors()
			}
			return snap, nil
		})
		if err != nil {
			return err
		}
		defer msrv.Close()
		exporter = msrv
		exporter.SetSysModelSHA256(modelSHA)
		fmt.Printf("syn4ps3 Prometheus metrics listening on http://%s/metrics\n", msrv.Addr())
	}

	fmt.Printf("syn4ps3 sys tracer attached enforce=%s lsm=%v policy_mask=0x%x conf_th=%d stride=%d scope_cgroup=%d allow_pids=%d allow_cgroups=%d allow_comms=%d allow_inodes=%d pin_dir=%s fast_filter=%v model_sha256=%s model_signed=%v model_epoch=%d model_slots=%d alert_format=%s lineage=%v k8s_auto=%v autopilot=%v alert_sink=%v\n",
		enforceStr, runner.LSMAttached(), mask, *confThreshold, *evalStride, scopeID,
		len(allowPIDs), len(allowCgroups), len(allowComms), len(allowInodes), *pinDir, useFastFilter, modelSHA, modelSigned, modelEpoch, len(models), format, withLineage,
		*k8sAuto, ap != nil, sink != nil)
	if *xdpPinDir != "" {
		fmt.Printf("xdp escalation enabled: pin_dir=%s bump=8 quarantine_ttl=%s\n", *xdpPinDir, *quarantineTTL)
	}

	// Bidirectional sys<->XDP quarantine with TTL.
	var (
		qMu        sync.Mutex
		qExpiries  = make(map[netip.Addr]time.Time)
		xdpTainted = make(map[netip.Addr]bool)
	)
	if *xdpPinDir != "" {
		// Host -> XDP reaper: release expired quarantines back into the XDP flow map.
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ticker.C:
					var expired []netip.Addr
					qMu.Lock()
					for addr, exp := range qExpiries {
						if !now.Before(exp) {
							delete(qExpiries, addr)
							expired = append(expired, addr)
						}
					}
					qMu.Unlock()
					for _, addr := range expired {
						if uerr := synbpf.UnquarantineXDPPeerPinned(*xdpPinDir, addr); uerr != nil {
							fmt.Fprintf(os.Stderr, "xdp unquarantine warning for %s: %v\n", addr, uerr)
						} else {
							fmt.Fprintf(os.Stderr, "xdp quarantine expired, released peer %s\n", addr)
						}
					}
				}
			}
		}()
		// XDP -> Host poller: taint locally connecting processes for XDP-dropped peers.
		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			lastErr := ""
			poll := func() {
				entries, lerr := synbpf.ListQuarantinedXDPPeersPinned(*xdpPinDir)
				if lerr != nil {
					if msg := lerr.Error(); msg != lastErr {
						lastErr = msg
						fmt.Fprintf(os.Stderr, "xdp quarantine poll warning: %v\n", lerr)
					}
					return
				}
				lastErr = ""
				current := make(map[netip.Addr]bool, len(entries))
				for _, entry := range entries {
					addr, perr := netip.ParseAddr(entry.PeerIP)
					if perr != nil {
						continue
					}
					addr = addr.Unmap()
					current[addr] = true
					if xdpTainted[addr] {
						continue
					}
					if aerr := synbpf.AddSuspectPeerPinned(*pinDir, addr, uint32(entry.LastConf), *quarantineTTL); aerr != nil {
						fmt.Fprintf(os.Stderr, "sys suspect-peer taint warning for %s: %v\n", addr, aerr)
						continue
					}
					xdpTainted[addr] = true
				}
				for addr := range xdpTainted {
					if !current[addr] {
						delete(xdpTainted, addr)
					}
				}
			}
			poll()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					poll()
				}
			}
		}()
	}

	watchReloadSignal(ctx, func() {
		m, sha, _, _, merr := loadSysModelFile(*weights, *sysModelPubkey, *minEpoch)
		if merr != nil {
			fmt.Fprintf(os.Stderr, "SIGHUP sys model_id=0 reload failed: %v\n", merr)
		} else if slot, serr := runner.HotSwapModel(0, m); serr != nil {
			fmt.Fprintf(os.Stderr, "SIGHUP sys model_id=0 hot-swap failed: %v\n", serr)
		} else {
			if exporter != nil {
				exporter.SetSysModelSHA256(sha)
			}
			fmt.Fprintf(os.Stderr, "SIGHUP: hot-swapped sys model_id=0 from %s (active_slot=%d model_sha256=%s)\n", *weights, slot, sha)
		}
		for _, spec := range slots {
			sm, ssha, _, _, serr := loadSysModelFile(spec.path, *sysModelPubkey, *minEpoch)
			if serr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP sys model_id=%d reload failed: %v\n", spec.id, serr)
				continue
			}
			if slot, herr := runner.HotSwapModel(spec.id, sm); herr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP sys model_id=%d hot-swap failed: %v\n", spec.id, herr)
			} else {
				fmt.Fprintf(os.Stderr, "SIGHUP: hot-swapped sys model_id=%d from %s (active_slot=%d model_sha256=%s)\n", spec.id, spec.path, slot, ssha)
			}
		}
		if sink != nil {
			if terr := sink.ReloadTLS(); terr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP alert sink TLS reload failed: %v\n", terr)
			} else {
				fmt.Fprintf(os.Stderr, "SIGHUP: reloaded alert sink TLS configuration\n")
			}
		}
	})

	var lastTighten time.Time
	return runner.WatchEvents(ctx, func(ev synbpf.SysEvent) bool {
		if ap != nil && ev.CgroupID != 0 {
			if ev.Action == synbpf.SysActLSMDeny {
				ap.RecordLSMDeny(ev.CgroupID)
			}
			exePath := ""
			var key synbpf.SysInodeKey
			if ev.PredClass == 0 {
				if k, kerr := synbpf.ResolvePIDExeInode(ev.PID); kerr == nil {
					key = k
				}
				exePath, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", ev.PID))
			}
			ap.ObserveWithInode(ev.CgroupID, ev.PredClass, ev.Confidence, uint8(*confThreshold), exePath, key.Dev, key.Ino, time.Now())
		}
		if *xdpPinDir != "" && isHighConfSysAlert(ev, uint8(*confThreshold)) && time.Since(lastTighten) >= 10*time.Second {
			lastTighten = time.Now()
			if terr := synbpf.TightenXDPFromSysPinned(*xdpPinDir, 8); terr != nil {
				fmt.Fprintf(os.Stderr, "xdp tighten warning: %v\n", terr)
			}
		}
		if *xdpPinDir != "" && ev.Action >= synbpf.SysActAuditAlert && ev.PredClass != 0 &&
			isHighConfSysAlert(ev, uint8(*confThreshold)) && ev.PeerIP != "" {
			switch ev.PredClass {
			case 4, 3, 7: // fileless_exec, code_injection, cred_exfil_shell
				if ip := net.ParseIP(ev.PeerIP); ip != nil {
					if qerr := synbpf.QuarantineXDPPeerFromSysPinned(*xdpPinDir, ip, ev.PredClass, ev.Confidence); qerr != nil {
						fmt.Fprintf(os.Stderr, "xdp quarantine warning for %s: %v\n", ev.PeerIP, qerr)
					} else {
						if addr, perr := netip.ParseAddr(ev.PeerIP); perr == nil {
							addr = addr.Unmap()
							qMu.Lock()
							qExpiries[addr] = time.Now().Add(*quarantineTTL)
							qMu.Unlock()
						}
						fmt.Fprintf(os.Stderr, "xdp quarantined peer %s class=%s conf=%d ttl=%s\n", ev.PeerIP, ev.PredName, ev.Confidence, *quarantineTTL)
					}
				}
			}
		}
		printRich := *asJSON || format != "json"
		needSink := sink != nil && ev.Action >= synbpf.SysActAuditAlert
		if printRich || needSink {
			var meta *sysmeta.WorkloadMeta
			if resolver != nil {
				if m, ok := resolver.Resolve(ev.CgroupID); ok {
					mm := m
					meta = &mm
				}
			}
			var lineageEntries []sysmeta.ProcessAncestor
			if format == "json" && withLineage {
				lineageEntries = sysmeta.ResolveProcessLineage(ev.PID, 6)
			}
			var buf bytes.Buffer
			if err := encodeSysAlertLine(&buf, format, ev, node, meta, lineageEntries, withLineage); err != nil {
				fmt.Fprintf(os.Stderr, "encode sys alert: %v\n", err)
				return false
			}
			if printRich {
				if _, werr := os.Stdout.Write(buf.Bytes()); werr != nil {
					fmt.Fprintf(os.Stderr, "write sys alert: %v\n", werr)
					return false
				}
			}
			if needSink {
				sink.Enqueue(bytes.TrimSpace(buf.Bytes()))
			}
		}
		if !printRich {
			fmt.Println(formatSysEventLine(ev))
		}
		return true
	})
}

func cmdSysRecord(args []string) error {
	fs := flag.NewFlagSet("sys-record", flag.ContinueOnError)
	weights := fs.String("weights", "testdata/v2_sys_model.json", "path to sys model JSON")
	outPath := fs.String("out", "", "output samples path (.csv or .jsonl, required)")
	label := fs.String("label", "benign_sys", "label for recorded samples (sys class name or 0..7)")
	filterComm := fs.String("filter-comm", "", "optional exact process comm filter")
	filterCgroup := fs.String("filter-cgroup", "", "optional cgroup ID or /sys/fs/cgroup/... path filter")
	duration := fs.Duration("duration", 30*time.Second, "recording duration")
	maxSamples := fs.Int("max-samples", 2000, "stop after recording N samples")
	pinDir := fs.String("pin-dir", "", "bpffs pin directory (empty = ephemeral, no collision with sys-serve)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) == "" {
		return errUsage("sys-record requires --out")
	}
	ext := strings.ToLower(filepath.Ext(*outPath))
	if ext != ".csv" && ext != ".jsonl" {
		return errUsage("--out %q must end in .csv or .jsonl", *outPath)
	}
	labelIdx, err := parseSysLabel(*label)
	if err != nil {
		return errUsage("--label: %v", err)
	}
	if *duration <= 0 {
		return errUsage("--duration must be > 0")
	}
	if *maxSamples <= 0 {
		return errUsage("--max-samples must be > 0")
	}
	var cgFilter uint64
	cgEnabled := strings.TrimSpace(*filterCgroup) != ""
	if cgEnabled {
		cgFilter, err = resolveCgroupSpec(*filterCgroup)
		if err != nil {
			return errUsage("--filter-cgroup: %v", err)
		}
	}

	model, err := nn.LoadV2JSON(*weights)
	if err != nil {
		return err
	}
	ctrl := synbpf.SysCtrl{
		PolicyMask:    0xFE,
		EnforceMode:   synbpf.SysEnforceAudit,
		EvalStride:    1,
		ConfThreshold: 220,
		Flags:         synbpf.SysFlagRecordFeatures,
	}
	sigCtx, sigCancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer sigCancel()

	runner, err := synbpf.LoadAndAttachSys(synbpf.SysLoadOptions{
		PinDir:    *pinDir,
		Models:    map[uint8]nn.V2Model{0: model},
		Ctrl:      ctrl,
		EnableLSM: true,
	})
	if err != nil {
		return err
	}
	defer func() {
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	ctx, cancel := context.WithTimeout(sigCtx, *duration)
	defer cancel()

	samples := make([]nn.V2Sample, 0, min(*maxSamples, 256))
	watchErr := runner.WatchSamples(ctx, func(ev synbpf.SysSampleEvent) bool {
		if *filterComm != "" && ev.Comm != *filterComm {
			return true
		}
		if cgEnabled && ev.CgroupID != cgFilter {
			return true
		}
		samples = append(samples, nn.V2Sample{Features: ev.Features, Label: labelIdx})
		return len(samples) < *maxSamples
	})
	if watchErr != nil {
		return watchErr
	}
	if ext == ".csv" {
		if err := nn.WriteSysSamplesCSV(*outPath, samples); err != nil {
			return err
		}
	} else {
		if err := nn.WriteSysSamplesJSONL(*outPath, samples); err != nil {
			return err
		}
	}
	fmt.Printf("recorded %d sys samples (label=%s) to %s\n", len(samples), nn.SysClassNames[labelIdx], *outPath)
	return nil
}

func cmdSysWatch(args []string) error {
	fs := flag.NewFlagSet("sys-watch", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	count := fs.Int("count", 0, "stop after receiving N events (0 = stream until SIGINT)")
	asJSON := fs.Bool("json", true, "output NDJSON events")
	alertFormat := fs.String("alert-format", "json", "alert output format: json, ocsf, or ecs")
	lineage := fs.Bool("lineage", false, "include process-tree lineage in alert output (auto-enabled for ocsf/ecs)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *count < 0 {
		return errUsage("--count must be >= 0")
	}
	format, err := parseSysAlertFormat(*alertFormat)
	if err != nil {
		return errUsage("%v", err)
	}
	withLineage := *lineage || format != "json"
	node, _ := os.Hostname()
	resolver := sysmeta.NewResolver("", "", 5*time.Second)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	enc := json.NewEncoder(os.Stdout)
	seen := 0
	var writeErr error
	err = synbpf.WatchSysEvents(ctx, *pinDir, func(ev synbpf.SysEvent) bool {
		seen++
		if *asJSON || format != "json" {
			var meta *sysmeta.WorkloadMeta
			if resolver != nil {
				if m, ok := resolver.Resolve(ev.CgroupID); ok {
					mm := m
					meta = &mm
				}
			}
			var werr error
			if format == "json" {
				var lineageEntries []sysmeta.ProcessAncestor
				if withLineage {
					lineageEntries = sysmeta.ResolveProcessLineage(ev.PID, 6)
				}
				werr = printSysEventJSONRich(enc, ev, meta, lineageEntries, withLineage)
			} else {
				werr = encodeSysAlertEvent(enc, format, ev, node, meta, true)
			}
			if werr != nil {
				writeErr = werr
				return false
			}
		} else {
			fmt.Println(formatSysEventLine(ev))
		}
		if *count > 0 && seen >= *count {
			return false
		}
		return true
	})
	if err != nil {
		return err
	}
	if writeErr != nil {
		return fmt.Errorf("encode sys watch event: %w", writeErr)
	}
	if *count > 0 && seen < *count {
		return fmt.Errorf("sys-watch received %d/%d events before exit", seen, *count)
	}
	return nil
}

func cmdSysProcs(args []string) error {
	fs := flag.NewFlagSet("sys-procs", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	limit := fs.Int("limit", 100, "maximum number of processes to print (0 = all)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *limit < 0 {
		return errUsage("--limit must be >= 0")
	}
	entries, err := synbpf.ReadSysProcsPinned(*pinDir)
	if err != nil {
		return err
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].EventCount != entries[j].EventCount {
			return entries[i].EventCount > entries[j].EventCount
		}
		return entries[i].TGID < entries[j].TGID
	})
	if *limit > 0 && len(entries) > *limit {
		entries = entries[:*limit]
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if entries == nil {
			entries = []synbpf.SysProcEntry{}
		}
		return enc.Encode(entries)
	}
	if len(entries) == 0 {
		fmt.Println("(no tracked processes)")
		return nil
	}
	for _, p := range entries {
		fmt.Printf("tgid=%-6d ppid=%-6d comm=%-16s euid=%d->%d cgroup=%d events=%-6d flags=0x%x pred=%s conf=%d/255 verdict=%d\n",
			p.TGID, p.PPID, p.Comm, p.StartEUID, p.LastEUID, p.CgroupID,
			p.EventCount, p.Flags, p.PredName, p.LastConf, p.LastVerdict)
	}
	return nil
}

func cmdSysStats(args []string) error {
	fs := flag.NewFlagSet("sys-stats", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	st, err := synbpf.ReadSysStatsPinned(*pinDir)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	fmt.Printf("events=%d evals=%d alerts=%d lsm_deny=%d sig_stop=%d sig_kill=%d allowlist_skip=%d inode_allow_skip=%d cgroup_taint=%d reentrant_skip=%d ring_emit=%d ring_drop=%d sample_emit=%d sample_drop=%d cred_drift=%d mem_anom=%d proc_insert=%d proc_exit=%d scope_bypass=%d fast_filter_skip=%d xdp_peer_taint=%d err=%d\n",
		st.EventsTotal, st.EvalCount, st.AlertCount, st.LSMDeny, st.SigStop, st.SigKill,
		st.AllowlistSkip, st.InodeAllowSkip, st.CgroupTaint, st.ReentrantSkip, st.RingEmit, st.RingDrop, st.SampleEmit, st.SampleDrop,
		st.CredDriftHits, st.MemAnomHits, st.ProcInsert, st.ProcExit, st.ScopeBypass, st.FastFilterSkip, st.XDPPeerTaint, st.Err)
	fmt.Printf("active_slot=%d active_model_id=%d enforce=%s lsm_attached=%v scope_cgroup_id=%d policy_mask=0x%x conf_threshold=%d\n",
		st.ActiveSlot, st.ActiveModelID, st.EnforceMode, st.LSMAttached, st.ScopeCgroupID, st.PolicyMask, st.ConfThreshold)
	return nil
}

func cmdSysSwap(args []string) error {
	fs := flag.NewFlagSet("sys-swap", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	modelID := fs.Uint("model-id", 0, "target sys model_id (0..3)")
	weightsPath := fs.String("weights", "", "path to new sys model JSON/raw/SYNS (required)")
	sysModelPubkey := fs.String("sys-model-pubkey", "", "optional Ed25519 public key (path or hex) enforcing fail-closed SYNS verification")
	minEpoch := fs.Uint64("min-epoch", 0, "minimum accepted SYNS v2 anti-rollback epoch")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*weightsPath) == "" {
		return errUsage("sys-swap requires --weights")
	}
	if *modelID >= synbpf.SysMaxModels {
		return errUsage("--model-id %d out of range [0..%d]", *modelID, synbpf.SysMaxModels-1)
	}
	model, _, _, _, err := loadSysModelFile(*weightsPath, *sysModelPubkey, *minEpoch)
	if err != nil {
		return err
	}
	slot, err := synbpf.HotSwapSysPinned(*pinDir, uint8(*modelID), model)
	if err != nil {
		return err
	}
	if *asJSON {
		out := struct {
			PinDir     string `json:"pin_dir"`
			ModelID    uint   `json:"model_id"`
			Weights    string `json:"weights"`
			ActiveSlot uint32 `json:"active_slot"`
		}{*pinDir, *modelID, *weightsPath, slot}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	fmt.Printf("atomically hot-swapped sys model_id=%d from %s (active_slot=%d)\n", *modelID, *weightsPath, slot)
	return nil
}

func cmdSysPolicy(args []string) error {
	fs := flag.NewFlagSet("sys-policy", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	modelID := fs.Uint("model-id", 0, "target sys model_id (0..3)")
	enforce := fs.String("enforce", "", "optional enforcement mode change: audit, lsm, signal-stop, or signal-kill")
	policyMask := fs.String("policy-mask", "", "optional policy mask change (hex/uint, e.g. 0xFE)")
	confThreshold := fs.Int("conf-threshold", -1, "optional confidence threshold change (-1 = unchanged)")
	evalStride := fs.Int("eval-stride", -1, "optional eval stride change (-1 = unchanged)")
	auditAll := fs.String("audit-all", "", "optional audit-all flag: true, false, or empty (unchanged)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *modelID >= synbpf.SysMaxModels {
		return errUsage("--model-id %d out of range [0..%d]", *modelID, synbpf.SysMaxModels-1)
	}
	var (
		newEnforce uint8
		enforceSet bool
	)
	if strings.TrimSpace(*enforce) != "" {
		mode, _, err := parseSysEnforceCLI(*enforce)
		if err != nil {
			return errUsage("%v", err)
		}
		newEnforce = mode
		enforceSet = true
	}
	var (
		newMask uint32
		maskSet bool
	)
	if strings.TrimSpace(*policyMask) != "" {
		m, err := parseMask32CLI(*policyMask)
		if err != nil {
			return errUsage("--policy-mask: %v", err)
		}
		newMask = m
		maskSet = true
	}
	if *confThreshold != -1 && (*confThreshold < 0 || *confThreshold > 255) {
		return errUsage("--conf-threshold %d out of range [0..255] (or -1 for unchanged)", *confThreshold)
	}
	if *evalStride != -1 && (*evalStride < 1 || *evalStride > 255) {
		return errUsage("--eval-stride %d out of range [1..255] (or -1 for unchanged)", *evalStride)
	}
	var (
		auditAllVal bool
		auditAllSet bool
	)
	switch strings.ToLower(strings.TrimSpace(*auditAll)) {
	case "":
	case "true", "1":
		auditAllVal, auditAllSet = true, true
	case "false", "0":
		auditAllVal, auditAllSet = false, true
	default:
		return errUsage("--audit-all %q must be true or false", *auditAll)
	}

	ctrl, err := synbpf.ReadSysCtrlPinned(*pinDir, uint8(*modelID))
	if err != nil {
		return err
	}
	if enforceSet {
		ctrl.EnforceMode = newEnforce
	}
	if maskSet {
		ctrl.PolicyMask = newMask
	}
	if *confThreshold >= 0 {
		ctrl.ConfThreshold = uint8(*confThreshold)
	}
	if *evalStride > 0 {
		ctrl.EvalStride = uint8(*evalStride)
	}
	if auditAllSet {
		if auditAllVal {
			ctrl.Flags |= synbpf.SysFlagAuditAll
		} else {
			ctrl.Flags &^= synbpf.SysFlagAuditAll
		}
	}
	if err := synbpf.SetSysCtrlPinned(*pinDir, uint8(*modelID), ctrl); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(ctrl)
	}
	fmt.Printf("updated sys_policy[%d] enforce=%s policy_mask=0x%x conf_threshold=%d eval_stride=%d audit_all=%v flags=0x%x\n",
		*modelID, synbpf.SysEnforceModeName(ctrl.EnforceMode), ctrl.PolicyMask, ctrl.ConfThreshold, ctrl.EvalStride,
		ctrl.Flags&synbpf.SysFlagAuditAll != 0, ctrl.Flags)
	return nil
}

func cmdSysAllowlist(args []string) error {
	op := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		op = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	fs := flag.NewFlagSet("sys-allowlist", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	pid := fs.Uint("pid", 0, "target PID")
	cgroup := fs.String("cgroup", "", "target cgroup ID or /sys/fs/cgroup/... path")
	comm := fs.String("comm", "", "target process comm")
	binary := fs.String("binary", "", "executable path resolved to (dev,inode) allowlist key")
	devFlag := fs.Uint64("dev", 0, "target inode device ID (must be paired with --ino)")
	inoFlag := fs.Uint64("ino", 0, "target inode number (must be paired with --dev)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, rest); err != nil {
		return err
	}
	devSet, inoSet := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "dev":
			devSet = true
		case "ino":
			inoSet = true
		}
	})
	if devSet != inoSet {
		return errUsage("sys-allowlist --dev and --ino must be provided together")
	}
	var inodeKey synbpf.SysInodeKey
	inodeSet := false
	if devSet && inoSet {
		inodeKey = synbpf.SysInodeKey{Dev: *devFlag, Ino: *inoFlag}
		inodeSet = true
	}
	var binKey synbpf.SysInodeKey
	binSet := false
	if strings.TrimSpace(*binary) != "" {
		key, err := synbpf.ResolveBinaryInode(strings.TrimSpace(*binary))
		if err != nil {
			return errUsage("--binary: %v", err)
		}
		binKey = key
		binSet = true
	}

	resolveCgroup := func() (uint64, bool, error) {
		if strings.TrimSpace(*cgroup) == "" {
			return 0, false, nil
		}
		id, err := resolveCgroupSpec(*cgroup)
		if err != nil {
			return 0, false, err
		}
		return id, true, nil
	}
	emitSnapshot := func() error {
		snap, err := synbpf.ListSysAllowlistPinned(*pinDir)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(snap)
		}
		fmt.Printf("pids=%v cgroups=%v comms=%v inodes=%v\n", snap.PIDs, snap.Cgroups, snap.Comms, snap.Inodes)
		return nil
	}

	switch op {
	case "add", "del", "delete", "rm":
		isAdd := op == "add"
		if *pid == 0 && strings.TrimSpace(*cgroup) == "" && strings.TrimSpace(*comm) == "" && !inodeSet && !binSet {
			return errUsage("sys-allowlist %s requires at least one of --pid, --cgroup, --comm, --binary, or --dev/--ino", op)
		}
		cgid, cgSet, err := resolveCgroup()
		if err != nil {
			return errUsage("--cgroup: %v", err)
		}
		if *pid != 0 {
			if isAdd {
				err = synbpf.AddSysAllowPIDPinned(*pinDir, uint32(*pid))
			} else {
				err = synbpf.DelSysAllowPIDPinned(*pinDir, uint32(*pid))
			}
			if err != nil {
				return err
			}
		}
		if cgSet {
			if isAdd {
				err = synbpf.AddSysAllowCgroupPinned(*pinDir, cgid)
			} else {
				err = synbpf.DelSysAllowCgroupPinned(*pinDir, cgid)
			}
			if err != nil {
				return err
			}
		}
		if strings.TrimSpace(*comm) != "" {
			// Comm allowlist keys are fixed 16-byte BPF map keys; truncate like sysCommKey.
			c := strings.TrimSpace(*comm)
			if isAdd {
				err = synbpf.AddSysAllowCommPinned(*pinDir, c)
			} else {
				err = synbpf.DelSysAllowCommPinned(*pinDir, c)
			}
			if err != nil {
				return err
			}
		}
		applyInode := func(key synbpf.SysInodeKey) error {
			if isAdd {
				return synbpf.AddSysAllowInodePinned(*pinDir, key)
			}
			return synbpf.DelSysAllowInodePinned(*pinDir, key)
		}
		if inodeSet {
			if err := applyInode(inodeKey); err != nil {
				return err
			}
		}
		if binSet {
			if err := applyInode(binKey); err != nil {
				return err
			}
		}
		if *asJSON {
			return emitSnapshot()
		}
		action := "added"
		if !isAdd {
			action = "removed"
		}
		fmt.Printf("%s sys allowlist entry in %s", action, *pinDir)
		if *pid != 0 {
			fmt.Printf(" pid=%d", *pid)
		}
		if cgSet {
			fmt.Printf(" cgroup=%d", cgid)
		}
		if strings.TrimSpace(*comm) != "" {
			fmt.Printf(" comm=%s", *comm)
		}
		if inodeSet {
			fmt.Printf(" inode=%d:%d", inodeKey.Dev, inodeKey.Ino)
		}
		if binSet {
			fmt.Printf(" inode=%d:%d", binKey.Dev, binKey.Ino)
		}
		fmt.Println()
		return nil
	case "list":
		snap, err := synbpf.ListSysAllowlistPinned(*pinDir)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(snap)
		}
		if len(snap.PIDs) == 0 && len(snap.Cgroups) == 0 && len(snap.Comms) == 0 && len(snap.Inodes) == 0 {
			fmt.Println("(allowlist empty)")
			return nil
		}
		for _, p := range snap.PIDs {
			fmt.Printf("pid=%d\n", p)
		}
		for _, c := range snap.Cgroups {
			fmt.Printf("cgroup=%d\n", c)
		}
		for _, c := range snap.Comms {
			fmt.Printf("comm=%s\n", c)
		}
		for _, k := range snap.Inodes {
			fmt.Printf("inode=%d:%d\n", k.Dev, k.Ino)
		}
		return nil
	default:
		return errUsage("unknown sys-allowlist subcommand %q (want add, del, or list)", op)
	}
}

func cmdSysQuarantine(args []string) error {
	fs := flag.NewFlagSet("sys-quarantine", flag.ContinueOnError)
	listFlag := fs.Bool("list", false, "list quarantined peers (default action when no add/remove given? requires explicit)")
	addIP := fs.String("add", "", "IP address to quarantine")
	removeIP := fs.String("remove", "", "IP address to release from quarantine")
	ttl := fs.Duration("ttl", 5*time.Minute, "quarantine TTL for --add")
	score := fs.Uint("score", 250, "suspect peer score for --add")
	target := fs.String("target", "both", "quarantine target: sys, xdp, or both")
	sysPinDir := fs.String("sys-pin-dir", "/sys/fs/bpf/syn4ps3_sys", "pinned sys tracer map directory")
	xdpPinDir := fs.String("xdp-pin-dir", "/sys/fs/bpf/syn4ps3_v2", "pinned XDP v2 map directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	addSet := strings.TrimSpace(*addIP) != ""
	removeSet := strings.TrimSpace(*removeIP) != ""
	actions := 0
	if *listFlag {
		actions++
	}
	if addSet {
		actions++
	}
	if removeSet {
		actions++
	}
	if actions != 1 {
		return errUsage("sys-quarantine requires exactly one of --list, --add <ip>, or --remove <ip>")
	}
	tgt := strings.ToLower(strings.TrimSpace(*target))
	switch tgt {
	case "sys", "xdp", "both":
	default:
		return errUsage("--target %q must be sys, xdp, or both", *target)
	}
	if *ttl <= 0 {
		return errUsage("--ttl must be > 0")
	}
	if *score > 0xFFFFFFFF {
		return errUsage("--score %d out of range [0..4294967295]", *score)
	}
	var addr netip.Addr
	if addSet || removeSet {
		rawIP := *addIP
		if removeSet {
			rawIP = *removeIP
		}
		a, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			return errUsage("invalid IP address %q: %v", rawIP, err)
		}
		addr = a.Unmap()
	}
	wantSys := tgt == "sys" || tgt == "both"
	wantXDP := tgt == "xdp" || tgt == "both"

	switch {
	case *listFlag:
		var sysPeers []synbpf.SysSuspectPeerEntry
		var xdpPeers []synbpf.XDPQuarantineEntry
		if wantSys {
			peers, err := synbpf.ListSuspectPeersPinned(*sysPinDir)
			if err != nil {
				return err
			}
			if peers == nil {
				peers = []synbpf.SysSuspectPeerEntry{}
			}
			sysPeers = peers
		}
		if wantXDP {
			peers, err := synbpf.ListQuarantinedXDPPeersPinned(*xdpPinDir)
			if err != nil {
				return err
			}
			if peers == nil {
				peers = []synbpf.XDPQuarantineEntry{}
			}
			xdpPeers = peers
		}
		if *asJSON {
			out := struct {
				Target   string                       `json:"target"`
				SysPeers []synbpf.SysSuspectPeerEntry `json:"sys_peers,omitempty"`
				XDPPeers []synbpf.XDPQuarantineEntry  `json:"xdp_peers,omitempty"`
			}{Target: tgt, SysPeers: sysPeers, XDPPeers: xdpPeers}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
		if wantSys {
			for _, p := range sysPeers {
				fmt.Printf("sys ip=%s score=%d hits=%d expires_ns=%d\n", p.IP, p.Score, p.Hits, p.ExpiresNS)
			}
		}
		if wantXDP {
			for _, p := range xdpPeers {
				fmt.Printf("xdp ip=%s family=%d verdict=%d last_pred=%d last_conf=%d packets=%d bytes=%d\n",
					p.PeerIP, p.Family, p.Verdict, p.LastPred, p.LastConf, p.Packets, p.Bytes)
			}
		}
		return nil

	case addSet:
		if wantSys {
			if err := synbpf.AddSuspectPeerPinned(*sysPinDir, addr, uint32(*score), *ttl); err != nil {
				return err
			}
		}
		if wantXDP {
			conf := uint8(255)
			if *score < 255 {
				conf = uint8(*score)
			}
			if err := synbpf.QuarantineXDPPeerFromSysPinned(*xdpPinDir, net.IP(addr.AsSlice()), 0, conf); err != nil {
				return err
			}
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"op": "add", "ip": addr.String(), "target": tgt, "score": uint32(*score), "ttl": ttl.String()})
		}
		fmt.Printf("quarantined %s target=%s score=%d ttl=%s\n", addr, tgt, *score, *ttl)
		return nil
	}

	// remove
	if wantSys {
		if err := synbpf.RemoveSuspectPeerPinned(*sysPinDir, addr); err != nil {
			return err
		}
	}
	if wantXDP {
		if err := synbpf.UnquarantineXDPPeerPinned(*xdpPinDir, addr); err != nil {
			return err
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"op": "remove", "ip": addr.String(), "target": tgt})
	}
	fmt.Printf("released quarantine for %s target=%s\n", addr, tgt)
	return nil
}

func cmdSysKeygen(args []string) error {
	fs := flag.NewFlagSet("sys-keygen", flag.ContinueOnError)
	outPriv := fs.String("out-priv", "", "output path for Ed25519 private key hex (required, 0600)")
	outPub := fs.String("out-pub", "", "output path for Ed25519 public key hex (required, 0644)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*outPriv) == "" || strings.TrimSpace(*outPub) == "" {
		return errUsage("sys-keygen requires --out-priv and --out-pub")
	}
	pub, err := nn.WriteEd25519KeypairFiles(*outPriv, *outPub)
	if err != nil {
		return err
	}
	fmt.Printf("generated Ed25519 sys_model keypair: priv=%s pub=%s pubkey=%x\n", *outPriv, *outPub, []byte(pub))
	return nil
}

func cmdSysSign(args []string) error {
	fs := flag.NewFlagSet("sys-sign", flag.ContinueOnError)
	modelPath := fs.String("model", "", "path to input sys model JSON/raw/SYNS (required)")
	key := fs.String("key", "", "Ed25519 private key file path or hex (required)")
	outPath := fs.String("out", "", "output path for signed SYNS envelope (required)")
	epoch := fs.Uint64("epoch", 0, "anti-rollback epoch for SYNS v2 envelope (0 = v1 envelope)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*modelPath) == "" || strings.TrimSpace(*key) == "" || strings.TrimSpace(*outPath) == "" {
		return errUsage("sys-sign requires --model, --key, and --out")
	}
	m, _, _, _, err := loadSysModelFile(*modelPath, "", 0)
	if err != nil {
		return err
	}
	raw, err := encodeV2ModelRawCmd(m)
	if err != nil {
		return err
	}
	priv, err := nn.LoadEd25519PrivateKey(*key)
	if err != nil {
		return err
	}
	var env []byte
	if *epoch > 0 {
		env, err = nn.SignSysModelRawWithEpoch(raw, priv, *epoch)
	} else {
		env, err = nn.SignSysModelRaw(raw, priv)
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, env, 0o644); err != nil {
		return fmt.Errorf("write signed sys model %s: %w", *outPath, err)
	}
	sha := nn.SHA256Hex(raw)
	fmt.Printf("signed sys model: out=%s bytes=%d epoch=%d model_sha256=%s\n", *outPath, len(env), *epoch, sha)
	return nil
}

func cmdSysVerifySig(args []string) error {
	fs := flag.NewFlagSet("sys-verify-sig", flag.ContinueOnError)
	inPath := fs.String("in", "", "path to signed SYNS sys model file (required)")
	pubkey := fs.String("pubkey", "", "Ed25519 public key file path or hex (required)")
	minEpoch := fs.Uint64("min-epoch", 0, "minimum accepted SYNS v2 anti-rollback epoch")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*pubkey) == "" {
		return errUsage("sys-verify-sig requires --in and --pubkey")
	}
	pub, err := nn.LoadEd25519PublicKey(*pubkey)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*inPath)
	if err != nil {
		return fmt.Errorf("read signed sys model %s: %w", *inPath, err)
	}
	payload, epoch, err := nn.VerifySysModelEnvelopeWithEpoch(data, pub, *minEpoch)
	if err != nil {
		return err
	}
	if len(payload) != synbpf.V2ModelRawSize {
		return fmt.Errorf("signed sys model payload must be %d bytes, got %d", synbpf.V2ModelRawSize, len(payload))
	}
	if _, err := decodeV2ModelRawCmd(payload); err != nil {
		return fmt.Errorf("signed sys model payload invalid: %w", err)
	}
	fmt.Printf("verified SYNS envelope: in=%s epoch=%d model_sha256=%s\n", *inPath, epoch, nn.SHA256Hex(payload))
	return nil
}

func cmdSysCgPolicy(args []string) error {
	fs := flag.NewFlagSet("sys-cg-policy", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	cgroup := fs.String("cgroup", "", "cgroup v2 path or numeric cgroup ID")
	modelID := fs.Uint("model-id", 0, "sys model_id for this cgroup (0..3)")
	enforce := fs.String("enforce", "audit", "enforcement mode: audit, lsm, signal-stop, or signal-kill")
	policyMask := fs.String("policy-mask", "0xFE", "bitmask of pred_class (0..7) subject to enforcement")
	confThreshold := fs.Uint("conf-threshold", 220, "minimum Softmax confidence (0..255) for alert/enforcement")
	remove := fs.Bool("remove", false, "remove the per-cgroup policy entry")
	list := fs.Bool("list", false, "list all per-cgroup policy entries")
	loadModel := fs.String("load-model", "", "optionally load a model into a pinned slot: <id>=<path>")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *modelID >= synbpf.SysMaxModels {
		return errUsage("--model-id %d out of range [0..%d]", *modelID, synbpf.SysMaxModels-1)
	}
	if *confThreshold > 255 {
		return errUsage("--conf-threshold %d out of range [0..255]", *confThreshold)
	}
	if *list && *remove {
		return errUsage("--list conflicts with --remove")
	}
	if *remove && strings.TrimSpace(*cgroup) == "" {
		return errUsage("--remove requires --cgroup")
	}
	cgSpec := strings.TrimSpace(*cgroup)
	if !*list && !*remove && cgSpec == "" && strings.TrimSpace(*loadModel) == "" {
		return errUsage("sys-cg-policy requires --list, --remove, --cgroup, or --load-model")
	}
	mask, err := parseMask32CLI(*policyMask)
	if err != nil {
		return errUsage("--policy-mask: %v", err)
	}
	var mode uint8
	enforceStr := ""
	if !*list && !*remove && cgSpec != "" {
		mode, enforceStr, err = parseSysEnforceCLI(*enforce)
		if err != nil {
			return errUsage("%v", err)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	if *asJSON {
		enc.SetIndent("", "  ")
	}
	if spec := strings.TrimSpace(*loadModel); spec != "" {
		eq := strings.IndexByte(spec, '=')
		if eq <= 0 || eq == len(spec)-1 {
			return errUsage("--load-model must be <id>=<path>")
		}
		id, perr := strconv.ParseUint(strings.TrimSpace(spec[:eq]), 10, 8)
		if perr != nil {
			return errUsage("--load-model id: %v", perr)
		}
		if id >= uint64(synbpf.SysMaxModels) {
			return errUsage("--load-model id %d out of range [0..%d]", id, synbpf.SysMaxModels-1)
		}
		m, sha, _, _, lerr := loadSysModelFile(strings.TrimSpace(spec[eq+1:]), "", 0)
		if lerr != nil {
			return lerr
		}
		if lerr := synbpf.LoadSysModelSlotPinned(*pinDir, uint8(id), m); lerr != nil {
			return lerr
		}
		if *asJSON {
			if err := enc.Encode(struct {
				PinDir  string `json:"pin_dir"`
				ModelID uint8  `json:"model_id"`
				SHA256  string `json:"model_sha256"`
			}{*pinDir, uint8(id), sha}); err != nil {
				return err
			}
		} else {
			fmt.Printf("loaded sys model_id=%d into pinned slot (model_sha256=%s)\n", id, sha)
		}
		if !*list && !*remove && cgSpec == "" {
			return nil
		}
	}
	if *list {
		entries, lerr := synbpf.ListCgroupPoliciesPinned(*pinDir)
		if lerr != nil {
			return lerr
		}
		if *asJSON {
			if entries == nil {
				entries = []synbpf.SysCgroupPolicyEntry{}
			}
			return enc.Encode(entries)
		}
		if len(entries) == 0 {
			fmt.Println("(no per-cgroup sys policies)")
			return nil
		}
		for _, e := range entries {
			fmt.Printf("cgroup=%d model_id=%d enforce=%s policy_mask=0x%x conf_threshold=%d flags=0x%x\n",
				e.CgroupID, e.Policy.ModelID, synbpf.SysEnforceModeName(e.Policy.EnforceMode),
				e.Policy.PolicyMask, e.Policy.ConfThreshold, e.Policy.Flags)
		}
		return nil
	}
	if cgSpec == "" {
		return errUsage("--cgroup is required")
	}
	cgID, err := resolveCgroupSpec(cgSpec)
	if err != nil {
		return errUsage("--cgroup: %v", err)
	}
	if *remove {
		if err := synbpf.RemoveCgroupPolicyPinned(*pinDir, cgID); err != nil {
			return err
		}
		if *asJSON {
			return enc.Encode(struct {
				PinDir   string `json:"pin_dir"`
				CgroupID uint64 `json:"cgroup_id"`
				Removed  bool   `json:"removed"`
			}{*pinDir, cgID, true})
		}
		fmt.Printf("removed per-cgroup sys policy cgroup_id=%d\n", cgID)
		return nil
	}
	pol := synbpf.SysCgroupPolicy{
		PolicyMask:    mask,
		EnforceMode:   mode,
		ModelID:       uint8(*modelID),
		ConfThreshold: uint8(*confThreshold),
	}
	if err := synbpf.SetCgroupPolicyPinned(*pinDir, cgID, pol); err != nil {
		return err
	}
	if *asJSON {
		return enc.Encode(struct {
			PinDir   string                 `json:"pin_dir"`
			CgroupID uint64                 `json:"cgroup_id"`
			Policy   synbpf.SysCgroupPolicy `json:"policy"`
		}{*pinDir, cgID, pol})
	}
	fmt.Printf("set per-cgroup sys policy cgroup_id=%d model_id=%d enforce=%s policy_mask=0x%x conf_threshold=%d\n",
		cgID, pol.ModelID, enforceStr, pol.PolicyMask, pol.ConfThreshold)
	return nil
}
