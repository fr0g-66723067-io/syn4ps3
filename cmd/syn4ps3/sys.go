package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/metrics"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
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

func formatSysEventLine(ev synbpf.SysEvent) string {
	return fmt.Sprintf("ts=%d tgid=%d pid=%d ppid=%d uid=%d euid=%d cgroup=%d comm=%q hook=%s action=%s model=%d slot=%d class=%s conf=%d path=%q peer=%s:%d",
		ev.TimestampNS, ev.TGID, ev.PID, ev.PPID, ev.UID, ev.EUID, ev.CgroupID,
		ev.Comm, ev.HookName, ev.ActionName, ev.ModelID, ev.ActiveSlot,
		ev.PredName, ev.Confidence, ev.PathHint, ev.PeerIP, ev.PeerPort)
}

func cmdSysServe(args []string) error {
	fs := flag.NewFlagSet("sys-serve", flag.ContinueOnError)
	weights := fs.String("weights", "testdata/v2_sys_model.json", "path to sys model JSON (required)")
	enforce := fs.String("enforce", "audit", "enforcement mode: audit, lsm, signal-stop, or signal-kill")
	policyMask := fs.String("policy-mask", "0xFE", "bitmask of pred_class (0..7) subject to enforcement (default 0xFE = classes 1..7)")
	confThreshold := fs.Uint("conf-threshold", 220, "minimum Softmax confidence (0..255) for alert/enforcement")
	evalStride := fs.Uint("eval-stride", 1, "evaluate model every N interesting host events (1..255)")
	auditAll := fs.Bool("audit-all", false, "emit ringbuf event for every evaluated hook, not just alerts")
	noLSM := fs.Bool("no-lsm", false, "do not attach BPF LSM hooks (tracepoint/fentry only)")
	scopeCgroup := fs.String("scope-cgroup", "", "optional cgroup v2 path limiting enforcement scope")
	allowPID := fs.String("allow-pid", "", "optional comma-separated PID allowlist")
	allowCgroup := fs.String("allow-cgroup", "", "optional comma-separated cgroup IDs or /sys/fs/cgroup/... paths")
	allowComm := fs.String("allow-comm", "", "optional comma-separated comm allowlist")
	allowBinary := fs.String("allow-binary", "", "optional comma-separated executable paths to allowlist by (dev,inode)")
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	metricsListen := fs.String("metrics-listen", "", "optional Prometheus /metrics listen address (e.g. 127.0.0.1:9110)")
	nodeName := fs.String("node-name", "", "node label for Prometheus metrics (default hostname)")
	xdpPinDir := fs.String("xdp-pin-dir", "", "optional pinned XDP v2 dir to tighten conf_threshold on high-confidence alerts")
	asJSON := fs.Bool("json", false, "output NDJSON events")
	if err := parseFlags(fs, args); err != nil {
		return err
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

	model, err := nn.LoadV2JSON(*weights)
	if err != nil {
		return err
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
	runner, err := synbpf.LoadAndAttachSys(synbpf.SysLoadOptions{
		PinDir:       *pinDir,
		Models:       map[uint8]nn.V2Model{0: model},
		Ctrl:         ctrl,
		EnableLSM:    !*noLSM,
		RequireLSM:   mode == synbpf.SysEnforceLSM,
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
				fmt.Printf("final sys stats: events=%d evals=%d alerts=%d lsm_deny=%d sig_stop=%d sig_kill=%d allowlist_skip=%d ring_emit=%d ring_drop=%d err=%d\n",
					st.EventsTotal, st.EvalCount, st.AlertCount, st.LSMDeny, st.SigStop, st.SigKill, st.AllowlistSkip, st.RingEmit, st.RingDrop, st.Err)
			}
		}
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	node := strings.TrimSpace(*nodeName)
	if node == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			node = h
		} else {
			node = "localhost"
		}
	}
	if *metricsListen != "" {
		msrv, err := metrics.Start(ctx, *metricsListen, func() (metrics.Snapshot, error) {
			st, err := runner.Stats()
			if err != nil {
				return metrics.Snapshot{}, err
			}
			return metrics.Snapshot{Node: node, Mode: "sys-" + enforceStr, Sys: &st}, nil
		})
		if err != nil {
			return err
		}
		defer msrv.Close()
		fmt.Printf("syn4ps3 Prometheus metrics listening on http://%s/metrics\n", msrv.Addr())
	}

	fmt.Printf("syn4ps3 sys tracer attached enforce=%s lsm=%v policy_mask=0x%x conf_th=%d stride=%d scope_cgroup=%d allow_pids=%d allow_cgroups=%d allow_comms=%d allow_inodes=%d pin_dir=%s\n",
		enforceStr, runner.LSMAttached(), mask, *confThreshold, *evalStride, scopeID,
		len(allowPIDs), len(allowCgroups), len(allowComms), len(allowInodes), *pinDir)
	if *xdpPinDir != "" {
		fmt.Printf("xdp escalation enabled: pin_dir=%s bump=8 on high-confidence alerts\n", *xdpPinDir)
	}

	watchReloadSignal(ctx, func() {
		m, merr := nn.LoadV2JSON(*weights)
		if merr != nil {
			fmt.Fprintf(os.Stderr, "SIGHUP sys model reload failed: %v\n", merr)
			return
		}
		if slot, serr := runner.HotSwapModel(0, m); serr != nil {
			fmt.Fprintf(os.Stderr, "SIGHUP sys model hot-swap failed: %v\n", serr)
		} else {
			fmt.Fprintf(os.Stderr, "SIGHUP: hot-swapped sys model_id=0 from %s (active_slot=%d)\n", *weights, slot)
		}
	})

	enc := json.NewEncoder(os.Stdout)
	var lastTighten time.Time
	return runner.WatchEvents(ctx, func(ev synbpf.SysEvent) bool {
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
						fmt.Fprintf(os.Stderr, "xdp quarantined peer %s class=%s conf=%d\n", ev.PeerIP, ev.PredName, ev.Confidence)
					}
				}
			}
		}
		if *asJSON {
			if err := printSysEventJSON(enc, ev); err != nil {
				fmt.Fprintf(os.Stderr, "encode sys event: %v\n", err)
				return false
			}
		} else {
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
	runner, err := synbpf.LoadAndAttachSys(synbpf.SysLoadOptions{
		PinDir: *pinDir,
		Models: map[uint8]nn.V2Model{0: model},
		Ctrl:   ctrl,
	})
	if err != nil {
		return err
	}
	defer func() {
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	sigCtx, sigCancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer sigCancel()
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
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *count < 0 {
		return errUsage("--count must be >= 0")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	enc := json.NewEncoder(os.Stdout)
	seen := 0
	var writeErr error
	err := synbpf.WatchSysEvents(ctx, *pinDir, func(ev synbpf.SysEvent) bool {
		seen++
		if *asJSON {
			if werr := enc.Encode(ev); werr != nil {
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
	fmt.Printf("events=%d evals=%d alerts=%d lsm_deny=%d sig_stop=%d sig_kill=%d allowlist_skip=%d inode_allow_skip=%d cgroup_taint=%d reentrant_skip=%d ring_emit=%d ring_drop=%d sample_emit=%d sample_drop=%d cred_drift=%d mem_anom=%d proc_insert=%d proc_exit=%d scope_bypass=%d err=%d\n",
		st.EventsTotal, st.EvalCount, st.AlertCount, st.LSMDeny, st.SigStop, st.SigKill,
		st.AllowlistSkip, st.InodeAllowSkip, st.CgroupTaint, st.ReentrantSkip, st.RingEmit, st.RingDrop, st.SampleEmit, st.SampleDrop,
		st.CredDriftHits, st.MemAnomHits, st.ProcInsert, st.ProcExit, st.ScopeBypass, st.Err)
	fmt.Printf("active_slot=%d active_model_id=%d enforce=%s lsm_attached=%v scope_cgroup_id=%d policy_mask=0x%x conf_threshold=%d\n",
		st.ActiveSlot, st.ActiveModelID, st.EnforceMode, st.LSMAttached, st.ScopeCgroupID, st.PolicyMask, st.ConfThreshold)
	return nil
}

func cmdSysSwap(args []string) error {
	fs := flag.NewFlagSet("sys-swap", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_sys", "bpffs pin directory")
	modelID := fs.Uint("model-id", 0, "target sys model_id (0..3)")
	weightsPath := fs.String("weights", "", "path to new sys model JSON (required)")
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
	model, err := nn.LoadV2JSON(*weightsPath)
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
