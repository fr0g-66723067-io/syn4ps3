package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/server"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestCLIExitCodesAndHelp(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no_args", nil, 2},
		{"help_flag", []string{"--help"}, 0},
		{"help_short", []string{"-h"}, 0},
		{"help_cmd", []string{"help"}, 0},
		{"version", []string{"version"}, 0},
		{"version_json", []string{"version", "--json"}, 0},
		{"version_extra_arg", []string{"version", "extra"}, 2},
		{"subcmd_help", []string{"verify", "-h"}, 0},
		{"unknown_cmd", []string{"not-a-command"}, 2},
		{"verify_json", []string{"verify", "--json"}, 0},
		{"send_missing_flags", []string{"send"}, 2},
		{"v2_send_bad_model", []string{"v2-send", "--model-id", "99"}, 2},
		{"mcp_serve_missing_nodes", []string{"mcp-serve"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tc.args); got != tc.want {
				t.Fatalf("run(%v) = %d, want %d", tc.args, got, tc.want)
			}
		})
	}
}

func TestAuthKeyResolutionPrecedence(t *testing.T) {
	t.Setenv("SYN4PS3_AUTH_KEY", "")

	// 1. No key and no --insecure-dev-key -> refuse.
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	af := bindAuthKeyFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := af.resolve(); err == nil {
		t.Fatalf("expected refusal when no key source is configured")
	}

	// 2. --insecure-dev-key succeeds with default key.
	fs2 := flag.NewFlagSet("test", flag.ContinueOnError)
	af2 := bindAuthKeyFlags(fs2)
	_ = fs2.Parse([]string{"--insecure-dev-key"})
	k0, k1, err := af2.resolve()
	if err != nil {
		t.Fatalf("insecure-dev-key failed: %v", err)
	}
	dk0, dk1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if k0 != dk0 || k1 != dk1 {
		t.Fatalf("insecure-dev-key mismatch")
	}

	// 3. --auth-key-file takes precedence over SYN4PS3_AUTH_KEY and --auth-key.
	keyFile := filepath.Join(t.TempDir(), "key.hex")
	fileKeyHex := "11112222333344445555666677778888"
	if err := os.WriteFile(keyFile, []byte(fileKeyHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYN4PS3_AUTH_KEY", "aaaaaaaabbbbbbbbccccccccdddddddd")
	fs3 := flag.NewFlagSet("test", flag.ContinueOnError)
	af3 := bindAuthKeyFlags(fs3)
	_ = fs3.Parse([]string{"--auth-key-file", keyFile, "--auth-key", wire.DefaultSipHashKeyHex})
	fk0, fk1, err := af3.resolve()
	if err != nil {
		t.Fatalf("auth-key-file failed: %v", err)
	}
	wk0, wk1, _ := wire.ParseHexKey128(fileKeyHex)
	if fk0 != wk0 || fk1 != wk1 {
		t.Fatalf("expected file key to take precedence")
	}

	// 4. All-zero key file is rejected.
	zeroFile := filepath.Join(t.TempDir(), "zero.hex")
	if err := os.WriteFile(zeroFile, []byte("00000000000000000000000000000000"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs4 := flag.NewFlagSet("test", flag.ContinueOnError)
	af4 := bindAuthKeyFlags(fs4)
	_ = fs4.Parse([]string{"--auth-key-file", zeroFile})
	if _, _, err := af4.resolve(); err == nil {
		t.Fatalf("expected all-zero key to be rejected")
	}
}

func TestCLIBYODatasetTrainAndQuantize(t *testing.T) {
	tmp := t.TempDir()

	// 1. Build a small v1 CSV dataset and run `syn4ps3 train --dataset ... --out-scaler ...`.
	v1CSV := filepath.Join(tmp, "v1.csv")
	var b1 []byte
	for c := 0; c < 4; c++ {
		for n := 0; n < 6; n++ {
			for i := 0; i < 16; i++ {
				if i >= c*4 && i < (c+1)*4 {
					b1 = append(b1, []byte("200.0,")...)
				} else {
					b1 = append(b1, []byte("-50.0,")...)
				}
			}
			b1 = append(b1, byte('0'+c), '\n')
		}
	}
	if err := os.WriteFile(v1CSV, b1, 0o644); err != nil {
		t.Fatal(err)
	}
	v1Weights := filepath.Join(tmp, "v1_w.json")
	v1Samples := filepath.Join(tmp, "v1_s.json")
	v1Scaler := filepath.Join(tmp, "v1_sc.json")
	if rc := run([]string{"train", "--dataset", v1CSV, "--epochs", "20", "--out-weights", v1Weights, "--out-samples", v1Samples, "--out-scaler", v1Scaler}); rc != 0 {
		t.Fatalf("train --dataset failed with rc=%d", rc)
	}
	if rc := run([]string{"train", "--out-scaler", v1Scaler}); rc != 2 {
		t.Fatalf("expected exit 2 when --out-scaler used without --dataset, got %d", rc)
	}

	// 2. Run `syn4ps3 quantize` and `syn4ps3 v2-quantize`.
	fw1Path := filepath.Join(tmp, "fw1.json")
	if err := os.WriteFile(fw1Path, []byte(`{"w1":[[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]],"b1":[0,0,0,0,0,0,0,0],"w2":[[1,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0]],"b2":[0,0,0,0]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	q1Out := filepath.Join(tmp, "q1.json")
	if rc := run([]string{"quantize", "--in", fw1Path, "--calib", v1CSV, "--scaler", v1Scaler, "--out-weights", q1Out, "--json"}); rc != 0 {
		t.Fatalf("quantize failed with rc=%d", rc)
	}
	if rc := run([]string{"quantize"}); rc != 2 {
		t.Fatalf("expected exit 2 on missing quantize flags, got %d", rc)
	}

	// 3. Build a v2 JSONL dataset + float v2 weights and exercise `v2-train --dataset` & `v2-quantize`.
	v2JL := filepath.Join(tmp, "v2.jsonl")
	var b2 []byte
	for c := 0; c < 8; c++ {
		for n := 0; n < 4; n++ {
			b2 = append(b2, []byte(`{"features":[`)...)
			for i := 0; i < 64; i++ {
				if i > 0 {
					b2 = append(b2, ',')
				}
				if i >= c*8 && i < (c+1)*8 {
					b2 = append(b2, []byte("100")...)
				} else {
					b2 = append(b2, []byte("-30")...)
				}
			}
			b2 = append(b2, []byte(`],"label":`)...)
			b2 = append(b2, byte('0'+c))
			b2 = append(b2, '}', '\n')
		}
	}
	if err := os.WriteFile(v2JL, b2, 0o644); err != nil {
		t.Fatal(err)
	}
	v2Weights := filepath.Join(tmp, "v2_w.json")
	v2Samples := filepath.Join(tmp, "v2_s.json")
	v2Scaler := filepath.Join(tmp, "v2_sc.json")
	if rc := run([]string{"v2-train", "--dataset", v2JL, "--epochs", "15", "--out-weights", v2Weights, "--out-samples", v2Samples, "--out-scaler", v2Scaler}); rc != 0 {
		t.Fatalf("v2-train --dataset failed with rc=%d", rc)
	}
	fw2Path := filepath.Join(tmp, "fw2.json")
	if err := os.WriteFile(fw2Path, []byte(`{"input_scale":127}`), 0o644); err != nil {
		t.Fatal(err)
	}
	q2Out := filepath.Join(tmp, "q2.json")
	if rc := run([]string{"v2-quantize", "--in", fw2Path, "--calib", v2JL, "--out-weights", q2Out, "--json"}); rc != 0 {
		t.Fatalf("v2-quantize failed with rc=%d", rc)
	}
}

func TestCLIV2ServeUDPAndFloatInputScaler(t *testing.T) {
	if rc := run([]string{"v2-serve-udp", "-h"}); rc != 0 {
		t.Fatalf("v2-serve-udp -h: got rc=%d", rc)
	}
	if rc := run([]string{"v2-serve-udp"}); rc != 2 {
		t.Fatalf("v2-serve-udp missing --model0: got rc=%d want 2", rc)
	}

	tmp := t.TempDir()
	// Train quick v1 and v2 models with scalers and test CLI --float-input --scaler end to end.
	v1CSV := filepath.Join(tmp, "v1.csv")
	var b1 strings.Builder
	for c := 0; c < 4; c++ {
		for n := 0; n < 4; n++ {
			for i := 0; i < 16; i++ {
				if i >= c*4 && i < (c+1)*4 {
					b1.WriteString("200.0,")
				} else {
					b1.WriteString("-20.0,")
				}
			}
			b1.WriteByte(byte('0' + c))
			b1.WriteByte('\n')
		}
	}
	if err := os.WriteFile(v1CSV, []byte(b1.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	v1W := filepath.Join(tmp, "v1_w.json")
	v1Sc := filepath.Join(tmp, "v1_sc.json")
	if rc := run([]string{"train", "--dataset", v1CSV, "--epochs", "20", "--out-weights", v1W, "--out-samples", "", "--out-scaler", v1Sc}); rc != 0 {
		t.Fatalf("train failed rc=%d", rc)
	}
	m1, err := nn.LoadJSON(v1W)
	if err != nil {
		t.Fatal(err)
	}
	srv1, err := server.ListenUDP("127.0.0.1:0", m1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv1.Serve(ctx) }()

	var f16 []string
	for i := 0; i < 16; i++ {
		if i < 4 {
			f16 = append(f16, "200.0")
		} else {
			f16 = append(f16, "-20.0")
		}
	}
	if rc := run([]string{"send", "--addr", srv1.Addr(), "--float-input", strings.Join(f16, ","), "--scaler", v1Sc, "--weights", v1W}); rc != 0 {
		t.Fatalf("send --float-input --scaler failed rc=%d", rc)
	}
	if rc := run([]string{"send", "--addr", srv1.Addr(), "--float-input", strings.Join(f16, ",")}); rc != 2 {
		t.Fatalf("expected exit 2 when --scaler omitted with --float-input, got %d", rc)
	}

	// Now test v2-send --float-input --scaler against ListenV2UDP
	v2CSV := filepath.Join(tmp, "v2.csv")
	var b2 strings.Builder
	for c := 0; c < 8; c++ {
		for n := 0; n < 4; n++ {
			for i := 0; i < 64; i++ {
				if i >= c*8 && i < (c+1)*8 {
					b2.WriteString("200.0,")
				} else {
					b2.WriteString("-20.0,")
				}
			}
			b2.WriteByte(byte('0' + c))
			b2.WriteByte('\n')
		}
	}
	if err := os.WriteFile(v2CSV, []byte(b2.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	v2W := filepath.Join(tmp, "v2_w.json")
	v2Sc := filepath.Join(tmp, "v2_sc.json")
	if rc := run([]string{"v2-train", "--dataset", v2CSV, "--max-dataset-bytes", "-1", "--out-weights", v2W, "--out-samples", ""}); rc != 2 {
		t.Fatalf("v2-train negative --max-dataset-bytes: got rc=%d want 2", rc)
	}
	if rc := run([]string{"v2-train", "--dataset", v2CSV, "--max-dataset-bytes", "64", "--out-weights", v2W, "--out-samples", ""}); rc == 0 {
		t.Fatalf("v2-train with tiny --max-dataset-bytes unexpectedly succeeded")
	}
	if rc := run([]string{"v2-train", "--dataset", v2CSV, "--max-dataset-bytes", "0", "--epochs", "15", "--out-weights", v2W, "--out-samples", "", "--out-scaler", v2Sc}); rc != 0 {
		t.Fatalf("v2-train failed rc=%d", rc)
	}
	m2, err := nn.LoadV2JSON(v2W)
	if err != nil {
		t.Fatal(err)
	}
	srv2, err := server.ListenV2UDP("127.0.0.1:0", server.V2UDPConfig{
		Models: map[uint8]nn.V2Model{0: m2},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv2.Serve(ctx) }()

	var f64 []string
	for i := 0; i < 64; i++ {
		if i < 8 {
			f64 = append(f64, "200.0")
		} else {
			f64 = append(f64, "-20.0")
		}
	}
	if rc := run([]string{"v2-send", "--addr", srv2.Addr(), "--op", "infer", "--float-input", strings.Join(f64, ","), "--scaler", v2Sc, "--weights", v2W}); rc != 0 {
		t.Fatalf("v2-send --op infer --float-input --scaler failed rc=%d", rc)
	}
	if rc := run([]string{"v2-send", "--addr", srv2.Addr(), "--op", "policy", "--float-input", strings.Join(f64, ","), "--scaler", v2Sc, "--weights", v2W}); rc != 0 {
		t.Fatalf("v2-send --op policy --float-input --scaler failed rc=%d", rc)
	}
}

func TestCLIKeygenAndV2ExtractPcap(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "swarm.key")
	if rc := run([]string{"keygen"}); rc != 2 {
		t.Fatalf("keygen without flags: got rc=%d want 2", rc)
	}
	if rc := run([]string{"keygen", "--out", keyPath}); rc != 0 {
		t.Fatalf("keygen --out failed rc=%d", rc)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 key mode, got %04o", info.Mode().Perm())
		}
	}
	// Refuses overwrite without --force, succeeds with --force
	if rc := run([]string{"keygen", "--out", keyPath}); rc != 1 {
		t.Fatalf("expected overwrite refusal rc=1, got %d", rc)
	}
	if rc := run([]string{"keygen", "--out", keyPath, "--force"}); rc != 0 {
		t.Fatalf("keygen --force failed rc=%d", rc)
	}

	// Build a minimal classic libpcap file with 2 distinct flows and extract -> train.
	var pcap bytes.Buffer
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], 1) // Ethernet
	pcap.Write(ghdr[:])

	writeRec := func(sec, usec uint32, srcIP net.IP, proto byte, dport uint16, plen int) {
		var pkt bytes.Buffer
		pkt.Write([]byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00})
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+plen))
		ip[8] = 64
		ip[9] = proto
		copy(ip[12:16], srcIP.To4())
		copy(ip[16:20], net.IPv4(10, 0, 0, 1).To4())
		pkt.Write(ip)
		l4 := make([]byte, 8+plen)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		pkt.Write(l4)
		raw := pkt.Bytes()
		var rh [16]byte
		binary.LittleEndian.PutUint32(rh[0:4], sec)
		binary.LittleEndian.PutUint32(rh[4:8], usec)
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(raw)))
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(raw)))
		pcap.Write(rh[:])
		pcap.Write(raw)
	}
	for i := 0; i < 8; i++ {
		writeRec(1700000000, uint32(i*40000), net.IPv4(10, 2, 0, 1), 1, 0, 56)
		writeRec(1700000001, uint32(i*150), net.IPv4(10, 2, 0, 2), 17, uint16(2000+i), 16)
	}
	pcapPath := filepath.Join(tmp, "sample.pcap")
	if err := os.WriteFile(pcapPath, pcap.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	csvOut := filepath.Join(tmp, "extracted.csv")
	if rc := run([]string{"v2-extract-pcap", "--in", pcapPath, "--out", csvOut, "--ip-labels", "10.2.0.1=benign_web,10.2.0.2=port_scan", "--stride", "4", "--min-packets", "4"}); rc != 0 {
		t.Fatalf("v2-extract-pcap failed rc=%d", rc)
	}
	modelOut := filepath.Join(tmp, "pcap_model.json")
	if rc := run([]string{"v2-train", "--dataset", csvOut, "--epochs", "10", "--out-weights", modelOut, "--out-samples", ""}); rc != 0 {
		t.Fatalf("v2-train on pcap-extracted CSV failed rc=%d", rc)
	}
}

func TestCLIAIAttackerPcapTrainAndPolicyBlock(t *testing.T) {
	tmp := t.TempDir()

	buildPcap := func(srcIP net.IP, multiPort bool, count int, iatUs uint32) []byte {
		var pcap bytes.Buffer
		var ghdr [24]byte
		binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
		binary.LittleEndian.PutUint16(ghdr[4:6], 2)
		binary.LittleEndian.PutUint16(ghdr[6:8], 4)
		binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
		binary.LittleEndian.PutUint32(ghdr[20:24], 1)
		pcap.Write(ghdr[:])

		tsUs := uint64(1700000000) * 1_000_000
		for i := 0; i < count; i++ {
			if i > 0 {
				tsUs += uint64(iatUs)
			}
			var pkt bytes.Buffer
			pkt.Write([]byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00})
			plen := 24
			dport := uint16(443)
			if multiPort {
				dport = uint16(18000 + (i % 16))
			} else {
				plen = 700
			}
			ip := make([]byte, 20)
			ip[0] = 0x45
			binary.BigEndian.PutUint16(ip[2:4], uint16(40+plen))
			ip[8] = 64
			ip[9] = 6 // TCP
			copy(ip[12:16], srcIP.To4())
			copy(ip[16:20], net.IPv4(10, 99, 42, 20).To4())
			pkt.Write(ip)
			tcp := make([]byte, 20+plen)
			binary.BigEndian.PutUint16(tcp[0:2], uint16(45000+(i%500)))
			binary.BigEndian.PutUint16(tcp[2:4], dport)
			tcp[12] = 5 << 4
			pkt.Write(tcp)
			raw := pkt.Bytes()
			var rh [16]byte
			binary.LittleEndian.PutUint32(rh[0:4], uint32(tsUs/1_000_000))
			binary.LittleEndian.PutUint32(rh[4:8], uint32(tsUs%1_000_000))
			binary.LittleEndian.PutUint32(rh[8:12], uint32(len(raw)))
			binary.LittleEndian.PutUint32(rh[12:16], uint32(len(raw)))
			pcap.Write(rh[:])
			pcap.Write(raw)
		}
		return pcap.Bytes()
	}

	atkPcap := filepath.Join(tmp, "ai_attacker.pcap")
	benPcap := filepath.Join(tmp, "benign.pcap")
	if err := os.WriteFile(atkPcap, buildPcap(net.IPv4(10, 99, 42, 10), true, 320, 200), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(benPcap, buildPcap(net.IPv4(10, 99, 42, 11), false, 240, 25000), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. v2-extract-pcap recognizes --label ai_attacker -> class 1.
	atkCSV := filepath.Join(tmp, "atk.csv")
	if rc := run([]string{"v2-extract-pcap", "--in", atkPcap, "--out", atkCSV, "--label", "ai_attacker", "--stride", "4", "--min-packets", "4"}); rc != 0 {
		t.Fatalf("v2-extract-pcap --label ai_attacker failed rc=%d", rc)
	}
	extracted, _, err := nn.LoadV2Dataset(atkCSV, nn.DatasetOptions{Scale: nn.ScaleNone})
	if err != nil || len(extracted) == 0 || extracted[0].Label != nn.AIAttackerClassAttacker {
		t.Fatalf("expected ai_attacker label=1, got err=%v n=%d label=%d", err, len(extracted), extracted[0].Label)
	}

	// 2. v2-train-ai-attacker trains directly from attacker + benign PCAPs and exports dataset/samples.
	wPath := filepath.Join(tmp, "ai_attacker_xdp.json")
	sPath := filepath.Join(tmp, "ai_attacker_samples.json")
	dPath := filepath.Join(tmp, "ai_attacker_dataset.csv")
	if rc := run([]string{
		"v2-train-ai-attacker",
		"--attack-pcap", atkPcap,
		"--benign-pcap", benPcap,
		"--epochs", "50",
		"--out-weights", wPath,
		"--out-samples", sPath,
		"--out-dataset", dPath,
		"--json",
	}); rc != 0 {
		t.Fatalf("v2-train-ai-attacker failed rc=%d", rc)
	}

	// 3. v2-train --data-type ai_attacker also trains cleanly from the exported CSV.
	wPath2 := filepath.Join(tmp, "ai_attacker_xdp_2.json")
	if rc := run([]string{
		"v2-train",
		"--data-type", "ai_attacker",
		"--dataset", dPath,
		"--epochs", "30",
		"--out-weights", wPath2,
		"--out-samples", "",
	}); rc != 0 {
		t.Fatalf("v2-train --data-type ai_attacker failed rc=%d", rc)
	}
	if rc := run([]string{"v2-train", "--attack-pcap", atkPcap, "--out-weights", wPath2, "--out-samples", ""}); rc != 2 {
		t.Fatalf("expected usage error rc=2 when --attack-pcap used without --data-type ai_attacker, got rc=%d", rc)
	}

	// 4. Verify live defensive blocking over v2-serve-udp with PolicyMask=0x02 (ai_attacker).
	model, err := nn.LoadV2JSON(wPath)
	if err != nil {
		t.Fatal(err)
	}
	samples, err := nn.LoadV2SamplesJSON(sPath)
	if err != nil {
		t.Fatal(err)
	}
	benIdx, atkIdx := -1, -1
	for i, s := range samples {
		if s.Label == nn.AIAttackerClassBenign && benIdx < 0 {
			benIdx = i
		}
		if s.Label == nn.AIAttackerClassAttacker && atkIdx < 0 {
			atkIdx = i
		}
	}
	if benIdx < 0 || atkIdx < 0 {
		t.Fatalf("expected both benign and ai_attacker samples in %s, got ben=%d atk=%d", sPath, benIdx, atkIdx)
	}

	srv, err := server.ListenV2UDP("127.0.0.1:0", server.V2UDPConfig{
		Models:     map[uint8]nn.V2Model{0: model},
		PolicyMask: nn.AIAttackerPolicyMask,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	// Benign flow passes policy check.
	if rc := run([]string{
		"v2-send", "--addr", srv.Addr(), "--data-type", "ai_attacker",
		"--op", "policy", "--samples", sPath, "--sample-idx", fmt.Sprintf("%d", benIdx),
		"--timeout", "100ms", "--retries", "1",
	}); rc != 0 {
		t.Fatalf("expected benign_web sample to be ALLOWED by policy 0x02, got rc=%d", rc)
	}
	// AI attacker flow is silently dropped under policy 0x02 (timeout -> non-zero rc).
	if rc := run([]string{
		"v2-send", "--addr", srv.Addr(), "--data-type", "ai_attacker",
		"--op", "policy", "--samples", sPath, "--sample-idx", fmt.Sprintf("%d", atkIdx),
		"--timeout", "50ms", "--retries", "0",
	}); rc == 0 {
		t.Fatalf("expected ai_attacker sample to be DROPPED by policy 0x02, but v2-send succeeded")
	}
	// Direct inference confirms pred=1(ai_attacker) with bit-exact parity.
	if rc := run([]string{
		"v2-send", "--addr", srv.Addr(), "--data-type", "ai_attacker",
		"--op", "infer", "--samples", sPath, "--sample-idx", fmt.Sprintf("%d", atkIdx),
		"--weights", wPath,
	}); rc != 0 {
		t.Fatalf("v2-send --data-type ai_attacker --op infer failed rc=%d", rc)
	}
}
