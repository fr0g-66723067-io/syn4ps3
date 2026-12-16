package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/sysmeta"
)

func TestSysAlertSinkFormatAndEncodingHelpers(t *testing.T) {
	for _, ok := range []string{"webhook", "elastic-bulk", "otlp"} {
		if got, err := parseSysAlertSinkFormat(ok); err != nil || got != ok {
			t.Fatalf("parseSysAlertSinkFormat(%q) = %q, %v", ok, got, err)
		}
	}
	if _, err := parseSysAlertSinkFormat("bogus"); err == nil {
		t.Fatalf("expected error for unsupported sink format")
	}

	ev := synbpf.SysEvent{
		TimestampNS: 123456789,
		PID:         4321,
		TGID:        4321,
		Comm:        "probe_cred",
		HookName:    "file_open",
		ActionName:  "audit_alert",
		PredName:    "cred_exfil_shell",
		PredClass:   7,
		Confidence:  240,
	}
	for _, format := range []string{"json", "ocsf", "ecs"} {
		var buf bytes.Buffer
		if err := encodeSysAlertLine(&buf, format, ev, "node-1", nil, nil, false); err != nil {
			t.Fatalf("encodeSysAlertLine(%s): %v", format, err)
		}
		line := bytes.TrimSpace(buf.Bytes())
		var parsed map[string]any
		if err := json.Unmarshal(line, &parsed); err != nil {
			t.Fatalf("encodeSysAlertLine(%s) did not produce JSON: %v (%s)", format, err, line)
		}
		if len(parsed) == 0 {
			t.Fatalf("encodeSysAlertLine(%s) produced empty JSON object", format)
		}
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	_ = w.Close()
	os.Stdout = old
	out := <-done
	_ = r.Close()
	return out
}

func TestSysTrainSyntheticAndDataset(t *testing.T) {
	tmp := t.TempDir()
	weights := filepath.Join(tmp, "sys_model.json")
	samples := filepath.Join(tmp, "sys_samples.json")
	var rc int
	stdout := captureStdout(t, func() {
		rc = run([]string{
			"sys-train",
			"--epochs", "1",
			"--seed", "2026",
			"--out-weights", weights,
			"--out-samples", samples,
			"--json",
		})
	})
	if rc != 0 {
		t.Fatalf("sys-train synthetic rc=%d", rc)
	}
	var summary struct {
		TrainSamples  int     `json:"train_samples"`
		TestSamples   int     `json:"test_samples"`
		QuantAccuracy float64 `json:"quant_accuracy"`
	}
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil {
		t.Fatalf("decode sys-train --json: %v\n%s", err, stdout)
	}
	if summary.TrainSamples == 0 || summary.TestSamples == 0 {
		t.Fatalf("unexpected sample counts: %+v", summary)
	}
	if _, err := nn.LoadV2JSON(weights); err != nil {
		t.Fatalf("load trained sys weights: %v", err)
	}
	if _, err := os.Stat(samples); err != nil {
		t.Fatalf("out-samples missing: %v", err)
	}

	// Dataset path with --label-map and --out-scaler.
	dsPath := filepath.Join(tmp, "custom_labels.csv")
	var b strings.Builder
	header := make([]string, 0, nn.V2InDim+1)
	for i := range nn.V2InDim {
		header = append(header, "f"+string(rune('0'+i/10))+string(rune('0'+i%10)))
	}
	header = append(header, "kind")
	b.WriteString(strings.Join(header, ","))
	b.WriteByte('\n')
	names := []string{"benign_sys", "priv_escalation", "mem_corruption", "code_injection", "fileless_exec", "container_escape", "kernel_tamper", "cred_exfil_shell"}
	for c := range 8 {
		for range 4 {
			for i := range nn.V2InDim {
				if i >= c*8 && i < (c+1)*8 {
					b.WriteString("100")
				} else {
					b.WriteString("-20")
				}
				if i < nn.V2InDim-1 {
					b.WriteByte(',')
				}
			}
			b.WriteByte(',')
			b.WriteString(names[c])
			b.WriteByte('\n')
		}
	}
	if err := os.WriteFile(dsPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	dsWeights := filepath.Join(tmp, "sys_ds_model.json")
	dsScaler := filepath.Join(tmp, "sys_ds_scaler.json")
	if rc := run([]string{
		"sys-train",
		"--dataset", dsPath,
		"--label-col", "kind",
		"--epochs", "1",
		"--out-weights", dsWeights,
		"--out-scaler", dsScaler,
	}); rc != 0 {
		t.Fatalf("sys-train --dataset rc=%d", rc)
	}
	if _, err := nn.LoadV2JSON(dsWeights); err != nil {
		t.Fatalf("load dataset-trained sys weights: %v", err)
	}
	if _, err := os.Stat(dsScaler); err != nil {
		t.Fatalf("out-scaler missing: %v", err)
	}

	// Validation errors.
	if rc := run([]string{"sys-train", "--out-scaler", dsScaler}); rc != 2 {
		t.Fatalf("expected rc=2 for --out-scaler without --dataset, got %d", rc)
	}
	if rc := run([]string{"sys-train", "--label-map", "badentry"}); rc != 2 {
		t.Fatalf("expected rc=2 for invalid --label-map, got %d", rc)
	}
}

func TestSysFlagParsingAndValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"sys_train_neg_epochs", []string{"sys-train", "--epochs", "-1"}, 2},
		{"sys_serve_bad_enforce", []string{"sys-serve", "--enforce", "bogus"}, 2},
		{"sys_serve_bad_mask", []string{"sys-serve", "--policy-mask", "zzz"}, 2},
		{"sys_serve_bad_conf", []string{"sys-serve", "--conf-threshold", "300"}, 2},
		{"sys_serve_bad_stride", []string{"sys-serve", "--eval-stride", "0"}, 2},
		{"sys_serve_lsm_conflict", []string{"sys-serve", "--enforce", "lsm", "--no-lsm"}, 2},
		{"sys_serve_bad_pid", []string{"sys-serve", "--allow-pid", "notapid"}, 2},
		{"sys_serve_bad_cgroup", []string{"sys-serve", "--allow-cgroup", "notacgroup"}, 2},
		{"sys_serve_bad_binary", []string{"sys-serve", "--allow-binary", filepath.Join(t.TempDir(), "no-such-binary")}, 2},
		{"sys_allowlist_add_bad_binary", []string{"sys-allowlist", "add", "--binary", filepath.Join(t.TempDir(), "no-such-binary")}, 2},
		{"sys_allowlist_dev_only", []string{"sys-allowlist", "add", "--dev", "1"}, 2},
		{"sys_allowlist_ino_only", []string{"sys-allowlist", "del", "--ino", "2"}, 2},
		{"sys_record_missing_out", []string{"sys-record"}, 2},
		{"sys_record_bad_ext", []string{"sys-record", "--out", "/tmp/x.txt"}, 2},
		{"sys_record_bad_label", []string{"sys-record", "--out", "/tmp/x.csv", "--label", "nope"}, 2},
		{"sys_swap_missing_weights", []string{"sys-swap"}, 2},
		{"sys_swap_bad_model", []string{"sys-swap", "--weights", "x.json", "--model-id", "9"}, 2},
		{"sys_policy_bad_model", []string{"sys-policy", "--model-id", "9"}, 2},
		{"sys_policy_bad_enforce", []string{"sys-policy", "--enforce", "bogus"}, 2},
		{"sys_policy_bad_mask", []string{"sys-policy", "--policy-mask", "zzz"}, 2},
		{"sys_policy_bad_conf_hi", []string{"sys-policy", "--conf-threshold", "300"}, 2},
		{"sys_policy_bad_conf_lo", []string{"sys-policy", "--conf-threshold", "-2"}, 2},
		{"sys_policy_bad_stride", []string{"sys-policy", "--eval-stride", "0"}, 2},
		{"sys_policy_bad_audit_all", []string{"sys-policy", "--audit-all", "maybe"}, 2},
		{"sys_allowlist_bad_op", []string{"sys-allowlist", "bogus"}, 2},
		{"sys_allowlist_add_no_target", []string{"sys-allowlist", "add"}, 2},
		{"sys_allowlist_bad_cgroup", []string{"sys-allowlist", "add", "--cgroup", "notacgroup"}, 2},
		{"sys_watch_neg_count", []string{"sys-watch", "--count", "-1"}, 2},
		{"sys_procs_neg_limit", []string{"sys-procs", "--limit", "-1"}, 2},
		{"sys_serve_bad_quarantine_ttl", []string{"sys-serve", "--quarantine-ttl", "0s"}, 2},
		{"sys_serve_bad_sink_format", []string{"sys-serve", "--alert-sink-format", "bogus"}, 2},
		{"sys_serve_bad_autopilot_soak", []string{"sys-serve", "--autopilot", "--autopilot-soak", "0s"}, 2},
		{"sys_serve_bad_spool_bytes", []string{"sys-serve", "--alert-spool-max-bytes", "0"}, 2},
		{"sys_quarantine_no_action", []string{"sys-quarantine"}, 2},
		{"sys_quarantine_add_remove", []string{"sys-quarantine", "--add", "203.0.113.5", "--remove", "203.0.113.5"}, 2},
		{"sys_quarantine_bad_ip", []string{"sys-quarantine", "--add", "notanip"}, 2},
		{"sys_quarantine_bad_target", []string{"sys-quarantine", "--list", "--target", "bogus"}, 2},
		{"sys_quarantine_bad_ttl", []string{"sys-quarantine", "--add", "203.0.113.5", "--ttl", "-1s"}, 2},
		{"sys_keygen_missing_out", []string{"sys-keygen"}, 2},
		{"sys_sign_missing_model", []string{"sys-sign"}, 2},
		{"sys_verify_sig_missing_pubkey", []string{"sys-verify-sig", "--in", "x"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tc.args); got != tc.want {
				t.Fatalf("run(%v) = %d, want %d", tc.args, got, tc.want)
			}
		})
	}

	// Help for every sys-* subcommand must exit 0.
	for _, cmd := range []string{
		"sys-train", "sys-serve", "sys-record", "sys-watch", "sys-procs",
		"sys-stats", "sys-swap", "sys-policy", "sys-allowlist",
		"sys-quarantine", "sys-keygen", "sys-sign", "sys-verify-sig",
		"sys-cg-policy",
	} {
		t.Run("help_"+cmd, func(t *testing.T) {
			if got := run([]string{cmd, "-h"}); got != 0 {
				t.Fatalf("run([%s -h]) = %d, want 0", cmd, got)
			}
		})
	}
}

func TestSysVerifyJSONAndHelp(t *testing.T) {
	var rc int
	stdout := captureStdout(t, func() {
		rc = run([]string{"verify", "--json"})
	})
	if rc != 0 {
		t.Fatalf("verify --json rc=%d", rc)
	}
	var out struct {
		Sys struct {
			HasBTF    bool `json:"has_btf"`
			HasBTFExt bool `json:"has_btf_ext"`
			Programs  []struct {
				Name     string `json:"name"`
				FloatOps int    `json:"float_ops"`
			} `json:"programs"`
		} `json:"sys"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode verify --json: %v\n%s", err, stdout)
	}
	if !out.Sys.HasBTF || !out.Sys.HasBTFExt {
		t.Fatalf("sys bundle missing BTF metadata: %+v", out.Sys)
	}
	if len(out.Sys.Programs) != 24 {
		t.Fatalf("sys program count = %d, want 24", len(out.Sys.Programs))
	}
	for _, p := range out.Sys.Programs {
		if p.FloatOps != 0 {
			t.Fatalf("sys program %s has float_ops=%d, want 0", p.Name, p.FloatOps)
		}
	}

	helpOut := captureStdout(t, func() {
		if got := run([]string{"help"}); got != 0 {
			t.Fatalf("help rc=%d", got)
		}
	})
	for _, cmd := range []string{
		"sys-train", "sys-serve", "sys-record", "sys-watch", "sys-procs",
		"sys-stats", "sys-swap", "sys-policy", "sys-allowlist",
		"sys-quarantine", "sys-keygen", "sys-sign", "sys-verify-sig",
	} {
		if !strings.Contains(helpOut, cmd) {
			t.Fatalf("help output missing %q", cmd)
		}
	}
}

func TestSysKeygenSignVerifyRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	modelPath := filepath.Join(tmp, "sys_model.json")
	if rc := run([]string{"sys-train", "--epochs", "1", "--seed", "2026", "--out-weights", modelPath}); rc != 0 {
		t.Fatalf("sys-train rc=%d", rc)
	}

	privPath := filepath.Join(tmp, "sys_priv.hex")
	pubPath := filepath.Join(tmp, "sys_pub.hex")
	keygenOut := captureStdout(t, func() {
		if rc := run([]string{"sys-keygen", "--out-priv", privPath, "--out-pub", pubPath}); rc != 0 {
			t.Fatalf("sys-keygen rc=%d", rc)
		}
	})
	if !strings.Contains(keygenOut, "pubkey=") {
		t.Fatalf("sys-keygen output missing pubkey: %s", keygenOut)
	}
	if info, err := os.Stat(privPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private key file mode check: info=%v err=%v", info, err)
	}

	signedPath := filepath.Join(tmp, "sys_model.syns")
	signOut := captureStdout(t, func() {
		if rc := run([]string{"sys-sign", "--model", modelPath, "--key", privPath, "--out", signedPath}); rc != 0 {
			t.Fatalf("sys-sign rc=%d", rc)
		}
	})
	sigData, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatalf("read signed model: %v", err)
	}
	if !nn.IsSignedSysModelEnvelope(sigData) {
		t.Fatalf("signed output lacks SYNS envelope magic")
	}
	if len(sigData) != nn.SysModelSignedHeaderBytes+2928 {
		t.Fatalf("signed envelope size = %d, want %d", len(sigData), nn.SysModelSignedHeaderBytes+2928)
	}
	sha := nn.SHA256Hex(sigData[nn.SysModelSignedHeaderBytes:])
	if !strings.Contains(signOut, sha) {
		t.Fatalf("sys-sign output missing sha %s: %s", sha, signOut)
	}

	verifyOut := captureStdout(t, func() {
		if rc := run([]string{"sys-verify-sig", "--in", signedPath, "--pubkey", pubPath}); rc != 0 {
			t.Fatalf("sys-verify-sig rc=%d", rc)
		}
	})
	if !strings.Contains(verifyOut, sha) {
		t.Fatalf("sys-verify-sig output missing sha %s: %s", sha, verifyOut)
	}

	// Tampered payload must fail verification.
	tampered := append([]byte(nil), sigData...)
	tampered[len(tampered)-1] ^= 0x01
	tamperedPath := filepath.Join(tmp, "sys_model_tampered.syns")
	if err := os.WriteFile(tamperedPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"sys-verify-sig", "--in", tamperedPath, "--pubkey", pubPath}); rc != 1 {
		t.Fatalf("sys-verify-sig tampered rc=%d, want 1", rc)
	}

	// Wrong public key must also fail verification.
	otherPub := filepath.Join(tmp, "other_pub.hex")
	otherPriv := filepath.Join(tmp, "other_priv.hex")
	if rc := run([]string{"sys-keygen", "--out-priv", otherPriv, "--out-pub", otherPub}); rc != 0 {
		t.Fatalf("second sys-keygen rc=%d", rc)
	}
	if rc := run([]string{"sys-verify-sig", "--in", signedPath, "--pubkey", otherPub}); rc != 1 {
		t.Fatalf("sys-verify-sig wrong pubkey rc=%d, want 1", rc)
	}
}

func TestSysSignVerifyEpochAndCgPolicyValidation(t *testing.T) {
	tmp := t.TempDir()
	modelPath := filepath.Join(tmp, "sys_model.json")
	if rc := run([]string{"sys-train", "--epochs", "1", "--seed", "2027", "--out-weights", modelPath}); rc != 0 {
		t.Fatalf("sys-train rc=%d", rc)
	}
	privPath := filepath.Join(tmp, "sys_priv.hex")
	pubPath := filepath.Join(tmp, "sys_pub.hex")
	if rc := run([]string{"sys-keygen", "--out-priv", privPath, "--out-pub", pubPath}); rc != 0 {
		t.Fatalf("sys-keygen rc=%d", rc)
	}
	signedPath := filepath.Join(tmp, "sys_model_v2.syns")
	signOut := captureStdout(t, func() {
		if rc := run([]string{"sys-sign", "--model", modelPath, "--key", privPath, "--out", signedPath, "--epoch", "5"}); rc != 0 {
			t.Fatalf("sys-sign --epoch 5 rc=%d", rc)
		}
	})
	if !strings.Contains(signOut, "epoch=5") {
		t.Fatalf("sys-sign output missing epoch=5: %s", signOut)
	}
	sigData, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatalf("read signed model: %v", err)
	}
	if len(sigData) != nn.SysModelSignedV2HeaderBytes+2928 {
		t.Fatalf("v2 signed envelope size = %d, want %d", len(sigData), nn.SysModelSignedV2HeaderBytes+2928)
	}

	verifyOut := captureStdout(t, func() {
		if rc := run([]string{"sys-verify-sig", "--in", signedPath, "--pubkey", pubPath, "--min-epoch", "5"}); rc != 0 {
			t.Fatalf("sys-verify-sig --min-epoch 5 rc=%d", rc)
		}
	})
	if !strings.Contains(verifyOut, "epoch=5") {
		t.Fatalf("sys-verify-sig output missing epoch=5: %s", verifyOut)
	}
	if rc := run([]string{"sys-verify-sig", "--in", signedPath, "--pubkey", pubPath, "--min-epoch", "6"}); rc != 1 {
		t.Fatalf("sys-verify-sig --min-epoch 6 rc=%d, want 1", rc)
	}

	// sys-cg-policy flag validation.
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"no_action", []string{"sys-cg-policy"}, 2},
		{"remove_no_cgroup", []string{"sys-cg-policy", "--remove"}, 2},
		{"list_and_remove", []string{"sys-cg-policy", "--list", "--remove", "--cgroup", "1"}, 2},
		{"bad_model_id", []string{"sys-cg-policy", "--cgroup", "1", "--model-id", "4"}, 2},
		{"bad_conf_threshold", []string{"sys-cg-policy", "--cgroup", "1", "--conf-threshold", "300"}, 2},
		{"bad_enforce", []string{"sys-cg-policy", "--cgroup", "1", "--enforce", "bogus"}, 2},
		{"bad_policy_mask", []string{"sys-cg-policy", "--cgroup", "1", "--policy-mask", "xyz"}, 2},
		{"bad_load_model", []string{"sys-cg-policy", "--load-model", "bad"}, 2},
		{"bad_load_model_id", []string{"sys-cg-policy", "--load-model", "4=" + modelPath}, 2},
	} {
		t.Run("cg_policy_"+tc.name, func(t *testing.T) {
			if got := run(tc.args); got != tc.want {
				t.Fatalf("run(%v) = %d, want %d", tc.args, got, tc.want)
			}
		})
	}
}

func TestSysAlertTimestampWallClockAndWorkloadImage(t *testing.T) {
	ev := synbpf.SysEvent{
		TimestampNS: 600_000_000_000, // 10 minutes of monotonic kernel uptime
		PID:         4321,
		TGID:        4321,
		Comm:        "probe_container",
		HookName:    "file_open",
		ActionName:  "audit_alert",
		PredName:    "code_injection",
		PredClass:   3,
		Confidence:  240,
	}
	meta := &sysmeta.WorkloadMeta{
		Namespace: "prod",
		PodName:   "web-0",
		Image:     "registry.example/web:v1.2.3",
	}
	in := buildSysAlertInput(ev, "node-1", meta, false)
	if in.Timestamp.Year() < 2020 {
		t.Fatalf("alert timestamp = %s (year %d), want UTC wall-clock year >= 2020", in.Timestamp, in.Timestamp.Year())
	}
	if !in.Timestamp.Equal(sysmeta.KtimeToWallTime(ev.TimestampNS)) {
		t.Fatalf("alert timestamp = %s, want %s", in.Timestamp, sysmeta.KtimeToWallTime(ev.TimestampNS))
	}
	if in.Workload == nil || in.Workload.Image != meta.Image {
		t.Fatalf("alert input dropped workload image: %+v", in.Workload)
	}
	for _, format := range []string{"ecs", "ocsf"} {
		var buf bytes.Buffer
		if err := encodeSysAlertEvent(json.NewEncoder(&buf), format, ev, "node-1", meta, false); err != nil {
			t.Fatalf("encodeSysAlertEvent(%s): %v", format, err)
		}
		out := buf.String()
		if !strings.Contains(out, meta.Image) {
			t.Fatalf("%s alert JSON dropped workload image: %s", format, out)
		}
		if strings.Contains(out, "1970-01-01") {
			t.Fatalf("%s alert JSON has 1970 epoch timestamp: %s", format, out)
		}
	}
}

func TestSysServeAlertSinkTLSFlagValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"cert_without_key", []string{"sys-serve", "--alert-sink-cert", "/tmp/client.crt"}},
		{"key_without_cert", []string{"sys-serve", "--alert-sink-key", "/tmp/client.key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tc.args); got != 2 {
				t.Fatalf("run(%v) = %d, want 2", tc.args, got)
			}
		})
	}
}

func TestMergePodPolicyAnnotation(t *testing.T) {
	base := synbpf.SysCgroupPolicy{
		ModelID:       0,
		EnforceMode:   synbpf.SysEnforceAudit,
		ConfThreshold: 220,
		PolicyMask:    0xFE,
	}
	got, err := mergePodPolicyAnnotation(base, sysmeta.PodPolicyAnnotation{
		HasModelSlot:     true,
		ModelSlot:        2,
		Enforce:          "signal-stop",
		HasConfThreshold: true,
		ConfThreshold:    180,
		HasPolicyMask:    true,
		PolicyMask:       0x0F,
	})
	if err != nil {
		t.Fatalf("mergePodPolicyAnnotation full: %v", err)
	}
	want := synbpf.SysCgroupPolicy{
		ModelID:       2,
		EnforceMode:   synbpf.SysEnforceSigStop,
		ConfThreshold: 180,
		PolicyMask:    0x0F,
	}
	if got != want {
		t.Fatalf("merged policy = %+v, want %+v", got, want)
	}
	unchanged, err := mergePodPolicyAnnotation(base, sysmeta.PodPolicyAnnotation{})
	if err != nil {
		t.Fatalf("mergePodPolicyAnnotation empty: %v", err)
	}
	if unchanged != base {
		t.Fatalf("empty annotation changed policy: %+v, want %+v", unchanged, base)
	}
	if _, err := mergePodPolicyAnnotation(base, sysmeta.PodPolicyAnnotation{Enforce: "bogus"}); err == nil {
		t.Fatalf("expected error for invalid enforce annotation")
	}
	parsed, ok := sysmeta.ParsePodPolicyAnnotations(map[string]string{
		sysmeta.AnnotationModelSlot:     "1",
		sysmeta.AnnotationEnforce:       "lsm",
		sysmeta.AnnotationConfThreshold: "200",
		sysmeta.AnnotationPolicyMask:    "254",
	})
	if !ok {
		t.Fatalf("ParsePodPolicyAnnotations returned ok=false")
	}
	merged, err := mergePodPolicyAnnotation(base, parsed)
	if err != nil {
		t.Fatalf("mergePodPolicyAnnotation parsed: %v", err)
	}
	wantParsed := synbpf.SysCgroupPolicy{
		ModelID:       1,
		EnforceMode:   synbpf.SysEnforceLSM,
		ConfThreshold: 200,
		PolicyMask:    254,
	}
	if merged != wantParsed {
		t.Fatalf("merged parsed policy = %+v, want %+v", merged, wantParsed)
	}
}
