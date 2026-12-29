package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outPath := fs.String("out", "", "write 32-hex-char 128-bit SipHash-2-4 key to this path with mode 0600")
	force := fs.Bool("force", false, "overwrite --out if it already exists")
	toStdout := fs.Bool("stdout", false, "print generated 32-hex-char key to stdout (mutually exclusive with --out)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if (*outPath == "" && !*toStdout) || (*outPath != "" && *toStdout) {
		return errUsage("keygen requires exactly one of --out <path> or --stdout")
	}

	var buf [16]byte
	var hexKey string
	for {
		if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
			return fmt.Errorf("generate 128-bit key: %w", err)
		}
		hexKey = hex.EncodeToString(buf[:])
		if _, _, err := wire.ParseHexKey128(hexKey); err == nil {
			break
		}
	}

	if *toStdout {
		fmt.Println(hexKey)
		return nil
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("key file %q already exists (pass --force to overwrite)", *outPath)
		}
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create parent dir: %w", err)
		}
	}
	tmpPath := *outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create temp key file: %w", err)
	}
	if _, err := f.WriteString(hexKey + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write key file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod key file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close key file: %w", err)
	}
	if err := os.Rename(tmpPath, *outPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install key file: %w", err)
	}
	fmt.Printf("wrote 128-bit SipHash-2-4 key to %s (mode 0600)\n", *outPath)
	return nil
}

func parseV2LabelSpecForType(dataType, raw string) (int, error) {
	if dataType == nn.DatasetTypeAIAttacker {
		return nn.ParseAIAttackerLabel(raw)
	}
	s := strings.TrimSpace(raw)
	if idx, err := strconv.Atoi(s); err == nil {
		if idx < 0 || idx >= nn.V2OutDim {
			return 0, fmt.Errorf("label %d out of range [0..%d]", idx, nn.V2OutDim-1)
		}
		return idx, nil
	}
	for i, name := range nn.V2ClassNames {
		if strings.EqualFold(s, name) {
			return i, nil
		}
	}
	switch strings.ToLower(s) {
	case "benign":
		return nn.AIAttackerClassBenign, nil
	case "ai_attacker", "ai-attacker", "aiattacker":
		return nn.AIAttackerClassAttacker, nil
	}
	return 0, fmt.Errorf("unknown v2 class label %q (expected 0..7 or class name like benign_web, ai_attacker, burst_ddos, port_scan)", raw)
}

func cmdV2ExtractPcap(args []string) error {
	fs := flag.NewFlagSet("v2-extract-pcap", flag.ContinueOnError)
	inPath := fs.String("in", "", "path to classic libpcap (.pcap) or PCAPNG (.pcapng) capture file (required)")
	outPath := fs.String("out", "", "output dataset path (.csv, .jsonl, or .json) (required)")
	format := fs.String("format", nn.DatasetFormatAuto, "output format: auto, csv, jsonl, or json")
	dataType := fs.String("data-type", nn.DatasetTypeNetwork, "label taxonomy: network or ai_attacker")
	labelStr := fs.String("label", "0", "default v2 class label (0..7 or class name, e.g. benign_web, ai_attacker, burst_ddos, port_scan)")
	ipLabelsStr := fs.String("ip-labels", "", "optional comma-separated per-source-IP overrides (e.g. 10.0.0.5=benign_web,10.0.0.6=ai_attacker)")
	onlySrcIPs := fs.String("only-src-ips", "", "optional comma-separated source IPv4/IPv6 allowlist (drop packets from other sources, e.g. ingress-only filtering)")
	onlyDstIPs := fs.String("only-dst-ips", "", "optional comma-separated destination IPv4/IPv6 allowlist (drop packets to other destinations, e.g. target IP)")
	stride := fs.Uint64("stride", 0, "emit a sample every N packets per flow (0 = one final snapshot per flow)")
	minPkts := fs.Uint64("min-packets", 4, "minimum packets per flow before emitting samples")
	maxSamples := fs.Int("max-samples", 0, "optional cap on emitted samples (0 = unlimited)")
	maxPcapBytes := fs.Int64("max-pcap-bytes", nn.MaxPcapBytes, "maximum PCAP file size in bytes (0 = unlimited)")
	includeSyn5 := fs.Bool("include-syn5", false, "include UDP/9998 SYN5 packets in flow tracking")
	appendMode := fs.Bool("append", false, "append samples to existing --out file (csv/jsonl only)")
	asJSON := fs.Bool("json", false, "print extraction summary as JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *inPath == "" || *outPath == "" {
		return errUsage("v2-extract-pcap requires --in and --out")
	}
	normType, err := nn.NormalizeDatasetType(*dataType)
	if err != nil {
		return errUsage("--data-type: %v", err)
	}
	if *maxPcapBytes < 0 {
		return errUsage("--max-pcap-bytes must be >= 0 (0 = unlimited)")
	}
	pcapMax := *maxPcapBytes
	if pcapMax == 0 {
		pcapMax = -1
	}
	defaultLabel, err := parseV2LabelSpecForType(normType, *labelStr)
	if err != nil {
		return errUsage("--label: %v", err)
	}
	ipLabels := make(map[string]int)
	if strings.TrimSpace(*ipLabelsStr) != "" {
		for _, item := range strings.Split(*ipLabelsStr, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			k, v, ok := strings.Cut(item, "=")
			if !ok {
				return errUsage("invalid --ip-labels entry %q (expected ip=label)", item)
			}
			ip := net.ParseIP(strings.TrimSpace(k))
			if ip == nil {
				return errUsage("invalid IP in --ip-labels: %q", k)
			}
			lbl, err := parseV2LabelSpecForType(normType, v)
			if err != nil {
				return errUsage("--ip-labels %q: %v", item, err)
			}
			ipLabels[ip.String()] = lbl
		}
	}

	rep, err := nn.ExtractPcapFile(*inPath, nn.PcapExtractOptions{
		Label:         defaultLabel,
		LabelBySrcIP:  ipLabels,
		IncludeSrcIPs: parseCommaPaths(*onlySrcIPs),
		IncludeDstIPs: parseCommaPaths(*onlyDstIPs),
		EvalStride:    *stride,
		MinPackets:    *minPkts,
		MaxSamples:    *maxSamples,
		IncludeSyn5:   *includeSyn5,
		MaxBytes:      pcapMax,
	})
	if err != nil {
		return err
	}
	if rep.SamplesEmitted == 0 {
		return fmt.Errorf("no flows met --min-packets=%d in %q (packets_read=%d ipv4=%d flows=%d)",
			*minPkts, *inPath, rep.PacketsRead, rep.IPv4Packets, rep.FlowsTracked)
	}
	if err := nn.WriteV2SamplesFormatted(*outPath, *format, rep.Samples, *appendMode); err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Printf("extracted %d v2 flow sample(s) from %s -> %s (packets=%d ipv4=%d flows=%d)\n",
		rep.SamplesEmitted, *inPath, *outPath, rep.PacketsRead, rep.IPv4Packets, rep.FlowsTracked)
	return nil
}
