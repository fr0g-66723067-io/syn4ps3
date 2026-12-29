package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/metrics"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/server"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func parseCommaPaths(spec string) []string {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(spec, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func resolveMaxPcapBytes(flagVal int64) (int64, error) {
	if flagVal < 0 {
		return 0, errUsage("--max-pcap-bytes must be >= 0 (0 = unlimited)")
	}
	if flagVal == 0 {
		return -1, nil
	}
	return flagVal, nil
}

func executeAIAttackerTrain(opts nn.AIAttackerTrainOptions, outWeights, outSamples, outDataset, outScaler string, asJSON bool) error {
	rep, err := nn.TrainV2AIAttacker(opts)
	if err != nil {
		return err
	}
	if err := rep.Model.SaveJSON(outWeights); err != nil {
		return err
	}
	if outSamples != "" {
		if err := nn.SaveV2SamplesJSON(outSamples, rep.EvalSubset); err != nil {
			return err
		}
	}
	if outDataset != "" {
		if err := nn.WriteV2SamplesFormatted(outDataset, nn.DatasetFormatAuto, rep.TrainingDataset, false); err != nil {
			return err
		}
	}
	if outScaler != "" && rep.DatasetStats.Scaler != nil {
		if err := rep.DatasetStats.Scaler.SaveJSON(outScaler); err != nil {
			return err
		}
	}

	if asJSON {
		out := struct {
			DataType              string                    `json:"data_type"`
			ClassNames            [nn.V2OutDim]string       `json:"class_names"`
			RecommendedPolicyMask uint32                    `json:"recommended_policy_mask"`
			FullPolicyMask        uint32                    `json:"full_policy_mask"`
			Seed                  int64                     `json:"seed"`
			Epochs                int                       `json:"epochs"`
			TrainSamples          int                       `json:"train_samples"`
			TestSamples           int                       `json:"test_samples"`
			FloatAccuracy         float64                   `json:"float_accuracy"`
			QuantAccuracy         float64                   `json:"quant_accuracy"`
			AttackRecall          float64                   `json:"attack_recall"`
			AttackBlockedRate     float64                   `json:"attack_blocked_rate"`
			BenignFalsePositive   float64                   `json:"benign_false_positive_rate"`
			FullPcapAttackRecall  float64                   `json:"full_pcap_attack_recall,omitempty"`
			FullPcapAttackEvalN   int                       `json:"full_pcap_attack_eval_samples,omitempty"`
			Shift1                uint32                    `json:"shift1"`
			Shift2                uint32                    `json:"shift2"`
			Shift3                uint32                    `json:"shift3"`
			Flags                 uint32                    `json:"flags"`
			DatasetStats          nn.AIAttackerDatasetStats `json:"dataset_stats"`
			OutWeights            string                    `json:"out_weights"`
			OutSamples            string                    `json:"out_samples,omitempty"`
			OutDataset            string                    `json:"out_dataset,omitempty"`
			OutScaler             string                    `json:"out_scaler,omitempty"`
		}{
			DataType:              rep.DataType,
			ClassNames:            rep.ClassNames,
			RecommendedPolicyMask: rep.RecommendedPolicyMask,
			FullPolicyMask:        rep.FullPolicyMask,
			Seed:                  opts.Seed,
			Epochs:                opts.Epochs,
			TrainSamples:          rep.TrainSamples,
			TestSamples:           rep.TestSamples,
			FloatAccuracy:         rep.FloatAccuracy,
			QuantAccuracy:         rep.QuantAccuracy,
			AttackRecall:          rep.AttackRecall,
			AttackBlockedRate:     rep.AttackBlockedRate,
			BenignFalsePositive:   rep.BenignFalsePositive,
			FullPcapAttackRecall:  rep.FullPcapAttackRecall,
			FullPcapAttackEvalN:   rep.FullPcapAttackEvalN,
			Shift1:                rep.Model.Shift1,
			Shift2:                rep.Model.Shift2,
			Shift3:                rep.Model.Shift3,
			Flags:                 rep.Model.Flags,
			DatasetStats:          rep.DatasetStats,
			OutWeights:            outWeights,
			OutSamples:            outSamples,
			OutDataset:            outDataset,
			OutScaler:             outScaler,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("trained ai_attacker v2 64->32->16->8 residual GELU MLP (seed=%d epochs=%d train=%d test=%d)\n",
		opts.Seed, opts.Epochs, rep.TrainSamples, rep.TestSamples)
	fmt.Printf("dataset: total=%d benign=%d ai_attacker=%d other_attacks=%d (pcap_attack=%d/%d pcap_benign=%d/%d synth_benign=%d)\n",
		rep.DatasetStats.TotalSamples,
		rep.DatasetStats.ClassCounts[nn.AIAttackerClassBenign],
		rep.DatasetStats.ClassCounts[nn.AIAttackerClassAttacker],
		rep.DatasetStats.OtherAttackSamples,
		rep.DatasetStats.AttackPcapKept, rep.DatasetStats.AttackPcapExtracted,
		rep.DatasetStats.BenignPcapKept, rep.DatasetStats.BenignPcapExtracted,
		rep.DatasetStats.SyntheticBenign)
	fmt.Printf("accuracy: float=%.2f%% quantized_int8=%.2f%% (shifts=%d,%d,%d flags=0x%x)\n",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3, rep.Model.Flags)
	if rep.FullPcapAttackEvalN > 0 {
		fmt.Printf("defense: ai_attacker_recall=%.2f%% blocked_0xfe=%.2f%% benign_fp=%.2f%% full_pcap_recall=%.2f%% (%d held-out)\n",
			rep.AttackRecall*100, rep.AttackBlockedRate*100, rep.BenignFalsePositive*100,
			rep.FullPcapAttackRecall*100, rep.FullPcapAttackEvalN)
	} else {
		fmt.Printf("defense: ai_attacker_recall=%.2f%% blocked_0xfe=%.2f%% benign_fp=%.2f%%\n",
			rep.AttackRecall*100, rep.AttackBlockedRate*100, rep.BenignFalsePositive*100)
	}
	fmt.Printf("wrote %s (serve inline block: v2-serve --model0 %s --inline-enforce --policy-mask 0x%02x)\n",
		outWeights, outWeights, rep.RecommendedPolicyMask)
	return nil
}

func cmdV2Train(args []string) error {
	fs := flag.NewFlagSet("v2-train", flag.ContinueOnError)
	seed := fs.Int64("seed", 2026, "deterministic RNG seed")
	epochs := fs.Int("epochs", 200, "training epochs")
	dataType := fs.String("data-type", nn.DatasetTypeNetwork, "training data type: network or ai_attacker")
	datasetPath := fs.String("dataset", "", "optional BYO labeled dataset (JSON, JSONL, or CSV, 64 features)")
	format := fs.String("format", nn.DatasetFormatAuto, "dataset format: auto, json, jsonl, or csv")
	scale := fs.String("scale", nn.ScaleAuto, "feature scaling mode: auto, none, maxabs, minmax, or zscore")
	labelsSpec := fs.String("labels", "", "optional comma-separated class names for string labels")
	splitRatio := fs.Float64("split", 0.8, "stratified train split ratio in (0, 1] when --dataset or --data-type ai_attacker is set")
	maxDatasetBytes := fs.Int64("max-dataset-bytes", nn.MaxDatasetBytes, "maximum dataset file size in bytes (0 = unlimited)")
	attackPcap := fs.String("attack-pcap", "", "comma-separated AI attacker .pcap/.pcapng file(s) (with --data-type ai_attacker)")
	benignPcap := fs.String("benign-pcap", "", "optional comma-separated benign baseline .pcap/.pcapng file(s) (with --data-type ai_attacker)")
	attackIPs := fs.String("attack-ips", "", "optional comma-separated attacker source IP(s) inside --attack-pcap (other IPs labeled benign_web)")
	onlySrcIPs := fs.String("only-src-ips", "", "optional comma-separated source IP filter for --attack-pcap (excludes server replies on bidirectional captures)")
	onlyDstIPs := fs.String("only-dst-ips", "", "optional comma-separated destination IP filter for --attack-pcap and --benign-pcap (target ingress filter)")
	stride := fs.Uint64("stride", 4, "PCAP extraction packet stride per flow (with --data-type ai_attacker)")
	minPkts := fs.Uint64("min-packets", 4, "PCAP extraction minimum packets per flow (with --data-type ai_attacker)")
	includeSyn5 := fs.Bool("include-syn5", false, "include UDP/9998 SYN5 packets during PCAP extraction")
	maxPcapBytes := fs.Int64("max-pcap-bytes", nn.MaxPcapBytes, "maximum PCAP file size in bytes (0 = unlimited)")
	maxSamplesPerClass := fs.Int("max-samples-per-class", 2000, "early-preserving cap per class for ai_attacker PCAP/dataset sampling (0 = unlimited)")
	syntheticBenign := fs.Int("synthetic-benign", 0, "synthetic benign_web count for ai_attacker (0 = auto-balance, -1 = disable)")
	includeOtherAttacks := fs.Bool("include-other-attacks", false, "also include flow-calibrated background attack classes 2..7 (port_scan..burst_ddos)")
	outWeights := fs.String("out-weights", "testdata/v2_weights_0.json", "output quantized v2 model JSON")
	outSamples := fs.String("out-samples", "testdata/v2_samples.json", "output 8-class labeled samples JSON")
	outDataset := fs.String("out-dataset", "", "optional output path to export balanced ai_attacker training dataset (.csv/.jsonl/.json)")
	outScaler := fs.String("out-scaler", "", "optional output path for fitted feature Scaler JSON")
	asJSON := fs.Bool("json", false, "print JSON training summary (supported with --data-type ai_attacker)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *epochs < 0 {
		return errUsage("--epochs must be >= 0")
	}
	normType, err := nn.NormalizeDatasetType(*dataType)
	if err != nil {
		return errUsage("--data-type: %v", err)
	}
	maxBytes, err := resolveMaxDatasetBytes(*maxDatasetBytes)
	if err != nil {
		return err
	}
	pcapMax, err := resolveMaxPcapBytes(*maxPcapBytes)
	if err != nil {
		return err
	}

	if normType == nn.DatasetTypeAIAttacker {
		if *maxSamplesPerClass < 0 {
			return errUsage("--max-samples-per-class must be >= 0 (0 = unlimited)")
		}
		maxPerSide := *maxSamplesPerClass
		if maxPerSide == 0 {
			maxPerSide = -1
		}
		if *outScaler != "" && *datasetPath == "" {
			return errUsage("--out-scaler requires --dataset")
		}
		effEpochs := *epochs
		if effEpochs == 0 {
			effEpochs = 220
		}
		effScale := *scale
		if !flagPassed(fs, "scale") {
			effScale = nn.ScaleNone
		}
		return executeAIAttackerTrain(nn.AIAttackerTrainOptions{
			Seed:                *seed,
			Epochs:              effEpochs,
			SplitRatio:          *splitRatio,
			AttackPcapPaths:     parseCommaPaths(*attackPcap),
			BenignPcapPaths:     parseCommaPaths(*benignPcap),
			AttackSrcIPs:        parseCommaPaths(*attackIPs),
			OnlySrcIPs:          parseCommaPaths(*onlySrcIPs),
			OnlyDstIPs:          parseCommaPaths(*onlyDstIPs),
			DatasetPath:         *datasetPath,
			DatasetFormat:       *format,
			DatasetScale:        effScale,
			DatasetMaxBytes:     maxBytes,
			EvalStride:          *stride,
			MinPackets:          *minPkts,
			IncludeSyn5:         *includeSyn5,
			PcapMaxBytes:        pcapMax,
			MaxSamplesPerSide:   maxPerSide,
			SyntheticBenign:     *syntheticBenign,
			IncludeOtherAttacks: *includeOtherAttacks,
		}, *outWeights, *outSamples, *outDataset, *outScaler, *asJSON)
	}

	if *attackPcap != "" || *benignPcap != "" || *attackIPs != "" || *onlySrcIPs != "" || *onlyDstIPs != "" || *includeOtherAttacks || *outDataset != "" {
		return errUsage("--attack-pcap, --benign-pcap, --attack-ips, --only-src-ips, --only-dst-ips, --include-other-attacks, and --out-dataset require --data-type ai_attacker (or v2-train-ai-attacker)")
	}
	if *outScaler != "" && *datasetPath == "" {
		return errUsage("--out-scaler requires --dataset")
	}

	var (
		rep nn.V2TrainReport
		sc  *nn.Scaler
	)
	if *datasetPath != "" {
		samples, fitted, lErr := nn.LoadV2Dataset(*datasetPath, nn.DatasetOptions{
			Format:   *format,
			Scale:    *scale,
			Labels:   parseLabelList(*labelsSpec),
			MaxBytes: maxBytes,
		})
		if lErr != nil {
			return lErr
		}
		sc = &fitted
		trainSet, testSet, sErr := nn.SplitV2Dataset(samples, *splitRatio, *seed)
		if sErr != nil {
			return errUsage("%v", sErr)
		}
		rep, err = nn.TrainV2OnDataset(*seed, *epochs, trainSet, testSet)
	} else {
		rep, err = nn.TrainV2AndQuantize(*seed, *epochs)
	}
	if err != nil {
		return err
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

	fmt.Printf("trained v2 64->32->16->8 residual GELU MLP (2,688 MACs, seed=%d epochs=%d train=%d test=%d)\n",
		*seed, *epochs, rep.TrainSamples, rep.TestSamples)
	fmt.Printf("accuracy: float=%.2f%% quantized_int8=%.2f%% (shifts=%d,%d,%d flags=0x%x)\n",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3, rep.Model.Flags)
	fmt.Printf("wrote %s (and %s)\n", *outWeights, *outSamples)
	return nil
}

func cmdV2TrainAIAttacker(args []string) error {
	fs := flag.NewFlagSet("v2-train-ai-attacker", flag.ContinueOnError)
	seed := fs.Int64("seed", 2026, "deterministic RNG seed")
	epochs := fs.Int("epochs", 220, "training epochs")
	attackPcap := fs.String("attack-pcap", "", "comma-separated AI attacker .pcap/.pcapng capture file(s)")
	benignPcap := fs.String("benign-pcap", "", "optional comma-separated benign baseline .pcap/.pcapng file(s)")
	attackIPs := fs.String("attack-ips", "", "optional comma-separated attacker source IP(s) inside --attack-pcap (other IPs labeled benign_web)")
	onlySrcIPs := fs.String("only-src-ips", "", "optional comma-separated source IP filter for --attack-pcap (excludes server replies on bidirectional captures)")
	onlyDstIPs := fs.String("only-dst-ips", "", "optional comma-separated destination IP filter for --attack-pcap and --benign-pcap (target ingress filter)")
	datasetPath := fs.String("dataset", "", "optional pre-extracted labeled dataset (CSV/JSON/JSONL, 64 features)")
	format := fs.String("format", nn.DatasetFormatAuto, "dataset format: auto, json, jsonl, or csv")
	scale := fs.String("scale", nn.ScaleNone, "dataset feature scaling mode: none, auto, maxabs, minmax, or zscore")
	splitRatio := fs.Float64("split", 0.8, "stratified train split ratio in (0, 1]")
	stride := fs.Uint64("stride", 4, "PCAP extraction packet stride per flow")
	minPkts := fs.Uint64("min-packets", 4, "PCAP extraction minimum packets per flow")
	includeSyn5 := fs.Bool("include-syn5", false, "include UDP/9998 SYN5 packets during PCAP extraction")
	maxPcapBytes := fs.Int64("max-pcap-bytes", nn.MaxPcapBytes, "maximum PCAP file size in bytes (0 = unlimited)")
	maxDatasetBytes := fs.Int64("max-dataset-bytes", nn.MaxDatasetBytes, "maximum dataset file size in bytes (0 = unlimited)")
	maxSamplesPerClass := fs.Int("max-samples-per-class", 2000, "early-preserving cap per class for PCAP/dataset sampling (0 = unlimited)")
	syntheticBenign := fs.Int("synthetic-benign", 0, "synthetic benign_web sample count (0 = auto-balance, -1 = disable)")
	includeOtherAttacks := fs.Bool("include-other-attacks", false, "also include flow-calibrated background attack classes 2..7 (port_scan..burst_ddos)")
	outWeights := fs.String("out-weights", "testdata/v2_ai_attacker_model.json", "output quantized ai_attacker v2 model JSON")
	outSamples := fs.String("out-samples", "", "optional output labeled eval samples JSON")
	outDataset := fs.String("out-dataset", "", "optional output path to export balanced training dataset (.csv/.jsonl/.json)")
	outScaler := fs.String("out-scaler", "", "optional output path for fitted feature Scaler JSON (requires --dataset)")
	asJSON := fs.Bool("json", false, "output JSON training summary")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *epochs < 0 {
		return errUsage("--epochs must be >= 0")
	}
	if *maxSamplesPerClass < 0 {
		return errUsage("--max-samples-per-class must be >= 0 (0 = unlimited)")
	}
	if *outScaler != "" && *datasetPath == "" {
		return errUsage("--out-scaler requires --dataset")
	}
	maxBytes, err := resolveMaxDatasetBytes(*maxDatasetBytes)
	if err != nil {
		return err
	}
	pcapMax, err := resolveMaxPcapBytes(*maxPcapBytes)
	if err != nil {
		return err
	}
	maxPerSide := *maxSamplesPerClass
	if maxPerSide == 0 {
		maxPerSide = -1
	}
	effEpochs := *epochs
	if effEpochs == 0 {
		effEpochs = 220
	}

	return executeAIAttackerTrain(nn.AIAttackerTrainOptions{
		Seed:                *seed,
		Epochs:              effEpochs,
		SplitRatio:          *splitRatio,
		AttackPcapPaths:     parseCommaPaths(*attackPcap),
		BenignPcapPaths:     parseCommaPaths(*benignPcap),
		AttackSrcIPs:        parseCommaPaths(*attackIPs),
		OnlySrcIPs:          parseCommaPaths(*onlySrcIPs),
		OnlyDstIPs:          parseCommaPaths(*onlyDstIPs),
		DatasetPath:         *datasetPath,
		DatasetFormat:       *format,
		DatasetScale:        *scale,
		DatasetMaxBytes:     maxBytes,
		EvalStride:          *stride,
		MinPackets:          *minPkts,
		IncludeSyn5:         *includeSyn5,
		PcapMaxBytes:        pcapMax,
		MaxSamplesPerSide:   maxPerSide,
		SyntheticBenign:     *syntheticBenign,
		IncludeOtherAttacks: *includeOtherAttacks,
	}, *outWeights, *outSamples, *outDataset, *outScaler, *asJSON)
}

func cmdV2TrainFlow(args []string) error {
	fs := flag.NewFlagSet("v2-train-flow", flag.ContinueOnError)
	seed := fs.Int64("seed", 4242, "deterministic RNG seed")
	epochs := fs.Int("epochs", 220, "training epochs")
	outWeights := fs.String("out-weights", "testdata/v2_flow_model.json", "output flow-calibrated v2 model JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *epochs < 0 {
		return errUsage("--epochs must be >= 0")
	}

	rep, err := nn.TrainV2FlowCalibrated(*seed, *epochs)
	if err != nil {
		return err
	}
	if err := rep.Model.SaveJSON(*outWeights); err != nil {
		return err
	}

	fmt.Printf("trained flow-calibrated v2 64->32->16->8 MLP (seed=%d epochs=%d train=%d test=%d)\n",
		*seed, *epochs, rep.TrainSamples, rep.TestSamples)
	fmt.Printf("flow accuracy: float=%.2f%% quantized_int8=%.2f%% (shifts=%d,%d,%d)\n",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)
	fmt.Printf("wrote %s\n", *outWeights)
	return nil
}

func cmdV2Serve(args []string) error {
	fs := flag.NewFlagSet("v2-serve", flag.ContinueOnError)
	iface := fs.String("iface", "", "network interface to attach v2 XDP engine (required)")
	mode := fs.String("mode", "driver", "XDP attach mode: driver, generic, or auto")
	model0 := fs.String("model0", "", "path to model_id=0 weights JSON (required)")
	model1 := fs.String("model1", "", "optional path to model_id=1 weights JSON")
	model2 := fs.String("model2", "", "optional path to model_id=2 weights JSON (e.g. flow-calibrated model)")
	policyMask := fs.Uint("policy-mask", 0x06, "bitmask of pred_class (0..7) to drop (default 0x06 = burst_ddos|port_scan)")
	inlineEnforce := fs.Bool("inline-enforce", false, "enable autonomous inline ML enforcement on passing L3/L4 traffic")
	evalStride := fs.Uint("eval-stride", 8, "re-classify live flows every N packets when inline-enforce is active")
	confThreshold := fs.Uint("conf-threshold", 80, "minimum Softmax confidence (0..255) for autonomous inline XDP_DROP")
	inlineModelID := fs.Uint("inline-model-id", 0, "model_id (0..7) used for autonomous inline flow defense")
	authFlags := bindAuthKeyFlags(fs)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	allowlistCIDRs := fs.String("allowlist-cidrs", "", "optional comma-separated IPv4/IPv6 CIDRs or IPs bypassing inline ML drop (e.g. 10.0.0.0/8,fd00::/8)")
	metricsListen := fs.String("metrics-listen", "", "optional Prometheus /metrics HTTP listen address (e.g. 127.0.0.1:9108)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *iface == "" || *model0 == "" {
		return errUsage("v2-serve requires --iface and --model0")
	}
	if *evalStride == 0 || *evalStride > 255 {
		return errUsage("--eval-stride %d out of range [1..255]", *evalStride)
	}
	if *confThreshold > 255 {
		return errUsage("--conf-threshold %d out of range [0..255]", *confThreshold)
	}
	if *inlineModelID >= wire.V2MaxModels {
		return errUsage("--inline-model-id %d out of range [0..%d]", *inlineModelID, wire.V2MaxModels-1)
	}

	k0, k1, err := authFlags.resolve()
	if err != nil {
		return err
	}

	baseCtrl := synbpf.V2ModelCtrl{
		PolicyMask:    uint32(*policyMask),
		InlineEnforce: *inlineEnforce,
		EvalStride:    uint8(*evalStride),
		ConfThreshold: uint8(*confThreshold),
		InlineModelID: uint8(*inlineModelID),
		AuthK0:        k0,
		AuthK1:        k1,
	}

	models := make(map[uint8]nn.V2Model)
	ctrls := make(map[uint8]synbpf.V2ModelCtrl)

	loadSlot := func(id uint8, path string) error {
		if path == "" {
			return nil
		}
		m, err := nn.LoadV2JSON(path)
		if err != nil {
			return err
		}
		models[id] = m
		ctrls[id] = baseCtrl
		return nil
	}
	if err := loadSlot(0, *model0); err != nil {
		return err
	}
	if err := loadSlot(1, *model1); err != nil {
		return err
	}
	if err := loadSlot(2, *model2); err != nil {
		return err
	}

	runner, err := synbpf.LoadAndAttachV2(*iface, *mode, *pinDir, models, ctrls)
	if err != nil {
		return err
	}
	allowCount := 0
	if strings.TrimSpace(*allowlistCIDRs) != "" {
		for _, raw := range strings.Split(*allowlistCIDRs, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if _, err := runner.AddAllowlistCIDR(raw); err != nil {
				_ = runner.Close()
				return fmt.Errorf("--allowlist-cidrs %q: %w", raw, err)
			}
			allowCount++
		}
	}
	defer func() {
		if st, err := runner.Stats(); err == nil {
			fmt.Printf("final v2 stats: rx_valid=%d tx_ok=%d policy_drop=%d inline_allow=%d inline_drop=%d allowlist_pass=%d tail_calls=%d weight_upd=%d auth_fail=%d flow_pkts=%d ring_emit=%d err=%d\n",
				st.RxValid, st.TxOK, st.PolicyDrop, st.InlineAllow, st.InlineDrop, st.AllowlistPass, st.TailCalls, st.WeightUpdate, st.AuthFail, st.FlowPackets, st.RingEmit, st.Err)
		}
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if *metricsListen != "" {
		msrv, err := metrics.Start(ctx, *metricsListen, func() (metrics.Snapshot, error) {
			st, err := runner.Stats()
			if err != nil {
				return metrics.Snapshot{}, err
			}
			plugs, _, _ := runner.PluginTelemetry(0)
			return metrics.Snapshot{Node: *iface, Mode: "xdp-" + *mode, V2: st, Plugins: plugs}, nil
		})
		if err != nil {
			return err
		}
		defer msrv.Close()
		fmt.Printf("syn4ps3 Prometheus metrics listening on http://%s/metrics\n", msrv.Addr())
	}

	fmt.Printf("syn4ps3 v2 XDP attached iface=%s mode=%s port=%d models=%d policy_mask=0x%x inline=%v stride=%d conf_th=%d allowlist=%d pin_dir=%s\n",
		*iface, *mode, wire.V2DefaultPort, len(models), *policyMask, *inlineEnforce, *evalStride, *confThreshold, allowCount, *pinDir)

	watchReloadSignal(ctx, func() {
		if *authFlags.keyFile != "" {
			nk0, nk1, rerr := authFlags.resolve()
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP auth-key reload failed: %v\n", rerr)
			} else if rerr := runner.RotateAuthKey(nk0, nk1, true); rerr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP auth-key rotate failed: %v\n", rerr)
			} else {
				fmt.Println("SIGHUP: rotated SipHash-2-4 auth key in v2_ctrl_map (previous key retained in grace slot)")
			}
		}
		for id, path := range map[uint8]string{0: *model0, 1: *model1, 2: *model2} {
			if path == "" {
				continue
			}
			m, merr := nn.LoadV2JSON(path)
			if merr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP model%d reload failed: %v\n", id, merr)
				continue
			}
			if slot, serr := runner.HotSwapModel(id, m); serr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP model%d hot-swap failed: %v\n", id, serr)
			} else {
				fmt.Printf("SIGHUP: atomically hot-swapped model%d -> active_slot=%d\n", id, slot)
			}
		}
	})

	<-ctx.Done()
	fmt.Println("received signal, detaching v2 XDP...")
	return nil
}

func cmdV2ServeUDP(args []string) error {
	fs := flag.NewFlagSet("v2-serve-udp", flag.ContinueOnError)
	listenAddr := fs.String("listen", fmt.Sprintf("127.0.0.1:%d", wire.V2DefaultPort), "IPv4 UDP listen address")
	model0 := fs.String("model0", "", "path to v2 model JSON for model_id 0 (required)")
	model1 := fs.String("model1", "", "optional path to v2 model JSON for model_id 1")
	model2 := fs.String("model2", "", "optional path to v2 model JSON for model_id 2")
	policyMask := fs.Uint("policy-mask", 0x06, "bitmask of classes to drop on OP_POLICY_ENFORCE")
	inlineEnforce := fs.Bool("inline-enforce", false, "initial inline_enforce flag reported by OP_PING")
	evalStride := fs.Uint("eval-stride", 8, "initial eval_stride (1..64) reported by OP_PING")
	confThreshold := fs.Uint("conf-threshold", 80, "initial conf_threshold (0..255) reported by OP_PING")
	inlineModelID := fs.Uint("inline-model-id", 0, "initial inline_model_id (0..7)")
	authFlags := bindAuthKeyFlags(fs)
	metricsListen := fs.String("metrics-listen", "", "optional Prometheus /metrics HTTP listen address (e.g. 127.0.0.1:9108)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *model0 == "" {
		return errUsage("v2-serve-udp requires --model0")
	}
	if *evalStride == 0 || *evalStride > 64 {
		return errUsage("--eval-stride %d out of range [1..64]", *evalStride)
	}
	if *confThreshold > 255 {
		return errUsage("--conf-threshold %d out of range [0..255]", *confThreshold)
	}
	if *inlineModelID >= wire.V2MaxModels {
		return errUsage("--inline-model-id %d out of range [0..%d]", *inlineModelID, wire.V2MaxModels-1)
	}
	k0, k1, err := authFlags.resolve()
	if err != nil {
		return err
	}

	models := make(map[uint8]nn.V2Model)
	loadSlot := func(id uint8, path string) error {
		if path == "" {
			return nil
		}
		m, err := nn.LoadV2JSON(path)
		if err != nil {
			return err
		}
		models[id] = m
		return nil
	}
	if err := loadSlot(0, *model0); err != nil {
		return err
	}
	if err := loadSlot(1, *model1); err != nil {
		return err
	}
	if err := loadSlot(2, *model2); err != nil {
		return err
	}

	srv, err := server.ListenV2UDP(*listenAddr, server.V2UDPConfig{
		Models:        models,
		AuthK0:        k0,
		AuthK1:        k1,
		PolicyMask:    uint32(*policyMask),
		InlineEnforce: *inlineEnforce,
		EvalStride:    uint8(*evalStride),
		ConfThreshold: uint8(*confThreshold),
		InlineModelID: uint8(*inlineModelID),
	})
	if err != nil {
		return err
	}
	defer func() {
		st := srv.Stats()
		fmt.Printf("final v2-udp stats: rx_valid=%d tx_ok=%d policy_drop=%d tail_calls=%d weight_upd=%d policy_set=%d flow_reset=%d auth_fail=%d tx_err=%d\n",
			st.RxValid, st.TxOK, st.PolicyDrop, st.TailCalls, st.WeightUpdate, st.PolicySet, st.FlowReset, st.AuthFail, st.TxErr)
		_ = srv.Close()
	}()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if *metricsListen != "" {
		msrv, err := metrics.Start(ctx, *metricsListen, func() (metrics.Snapshot, error) {
			st := srv.Stats()
			return metrics.Snapshot{
				Node: srv.Addr(),
				Mode: "v2-udp",
				V2: synbpf.V2Stats{
					RxValid:      st.RxValid,
					TxOK:         st.TxOK,
					PolicyDrop:   st.PolicyDrop,
					TailCalls:    st.TailCalls,
					WeightUpdate: st.WeightUpdate,
					PolicySet:    st.PolicySet,
					FlowReset:    st.FlowReset,
					AuthFail:     st.AuthFail,
					FlowPackets:  st.FlowPackets,
					RingEmit:     st.RingEmit,
					InlineAllow:  st.InlineAllow,
					InlineDrop:   st.InlineDrop,
					Err:          st.TxErr,
				},
			}, nil
		})
		if err != nil {
			return err
		}
		defer msrv.Close()
		fmt.Printf("syn4ps3 Prometheus metrics listening on http://%s/metrics\n", msrv.Addr())
	}
	watchReloadSignal(ctx, func() {
		if *authFlags.keyFile != "" {
			nk0, nk1, rerr := authFlags.resolve()
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP auth-key reload failed: %v\n", rerr)
			} else if rerr := srv.RotateAuthKey(nk0, nk1, true); rerr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP auth-key rotate failed: %v\n", rerr)
			} else {
				fmt.Println("SIGHUP: rotated SipHash-2-4 auth key in v2-serve-udp (previous key retained in grace slot)")
			}
		}
		for id, path := range map[uint8]string{0: *model0, 1: *model1, 2: *model2} {
			if path == "" {
				continue
			}
			m, merr := nn.LoadV2JSON(path)
			if merr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP model%d reload failed: %v\n", id, merr)
				continue
			}
			if slot, serr := srv.SwapModel(id, m); serr != nil {
				fmt.Fprintf(os.Stderr, "SIGHUP model%d swap failed: %v\n", id, serr)
			} else {
				fmt.Printf("SIGHUP: atomically swapped model%d -> active_slot=%d\n", id, slot)
			}
		}
	})

	fmt.Printf("syn4ps3 v2 userspace UDP server listening addr=%s models=%d policy_mask=0x%x\n",
		srv.Addr(), len(models), *policyMask)
	return srv.Serve(ctx)
}

func cmdV2RotateKey(args []string) error {
	fs := flag.NewFlagSet("v2-rotate-key", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory containing v2_ctrl_map")
	clearGrace := fs.Bool("clear-grace", false, "clear previous grace key slot instead of retaining old active key")
	authFlags := bindAuthKeyFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	k0, k1, err := authFlags.resolve()
	if err != nil {
		return err
	}
	keepPrev := !*clearGrace
	if err := synbpf.RotateAuthKeyPinned(*pinDir, k0, k1, keepPrev); err != nil {
		return err
	}
	if keepPrev {
		fmt.Printf("rotated SipHash-2-4 key on %s (previous key retained in grace slot)\n", *pinDir)
	} else {
		fmt.Printf("rotated SipHash-2-4 key on %s (previous grace key cleared)\n", *pinDir)
	}
	return nil
}

func cmdV2Send(args []string) error {
	fs := flag.NewFlagSet("v2-send", flag.ContinueOnError)
	addr := fs.String("addr", fmt.Sprintf("10.99.4.2:%d", wire.V2DefaultPort), "target IPv4 UDP address")
	op := fs.String("op", "infer", "opcode: infer, batch, policy, flow, ping, stats, delta, policy-set, flow-reset")
	dataType := fs.String("data-type", nn.DatasetTypeNetwork, "class label display taxonomy: network or ai_attacker")
	modelID := fs.Uint("model-id", 0, "target model_id (0..7)")
	samplesPath := fs.String("samples", "", "JSON file of labeled 64-feature v2 samples")
	floatInputStr := fs.String("float-input", "", "comma-separated 64 float64 feature values (for infer/policy, transformed via --scaler)")
	scalerPath := fs.String("scaler", "", "feature Scaler JSON path (required with --float-input)")
	sampleIdx := fs.Int("sample-idx", 0, "single sample index from --samples (for infer/policy)")
	batchLen := fs.Int("batch-len", 4, "batch size (1..4) for --op batch")
	weightsPath := fs.String("weights", "", "optional v2 model JSON to assert bit-exact parity")
	targetIP := fs.String("target-ip", "", "target flow IPv4 or IPv6 for --op flow / --op flow-reset (empty = sender IP)")
	authFlags := bindAuthKeyFlags(fs)
	updateSeq := fs.Uint("update-seq", 1, "monotonic update sequence for authenticated opcodes")
	neuron := fs.Uint("neuron", 0, "Layer-3 output neuron (0..7) for --op delta")
	biasDelta := fs.Int("bias-delta", 0, "signed int32 bias delta for --op delta")
	weightDelta := fs.Int("weight-delta", 0, "uniform signed int8 weight delta applied to w3[neuron][0..15]")
	policyMask := fs.Uint("policy-mask", 0x06, "policy_mask bitmask for --op policy-set")
	inlineEnforce := fs.Bool("inline-enforce", false, "inline_enforce flag for --op policy-set")
	evalStride := fs.Uint("eval-stride", 8, "eval_stride packets for --op policy-set")
	confThreshold := fs.Uint("conf-threshold", 80, "conf_threshold (0..255) for --op policy-set")
	inlineModelID := fs.Uint("inline-model-id", 0, "inline_model_id (0..7) for --op policy-set")
	timeout := fs.Duration("timeout", 200*time.Millisecond, "per-attempt receive timeout")
	retries := fs.Int("retries", 3, "maximum retransmission count")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	normType, err := nn.NormalizeDatasetType(*dataType)
	if err != nil {
		return errUsage("--data-type: %v", err)
	}
	if *modelID >= wire.V2MaxModels {
		return errUsage("--model-id %d out of range [0..%d]", *modelID, wire.V2MaxModels-1)
	}
	if *timeout <= 0 {
		return errUsage("--timeout must be > 0")
	}
	if *retries < 0 {
		return errUsage("--retries must be >= 0")
	}
	if *floatInputStr != "" && *scalerPath == "" {
		return errUsage("--float-input requires --scaler")
	}
	if *scalerPath != "" && *floatInputStr == "" {
		return errUsage("--scaler requires --float-input")
	}

	var refModel *nn.V2Model
	luts := nn.DefaultV2LUTs()
	if *weightsPath != "" {
		m, err := nn.LoadV2JSON(*weightsPath)
		if err != nil {
			return err
		}
		refModel = &m
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cl, err := client.DialV2(*addr, *timeout, *retries, 1)
	if err != nil {
		return err
	}
	defer cl.Close()

	mid := uint8(*modelID)

	switch *op {
	case "ping":
		rep, err := cl.ExchangeContext(ctx, wire.NewV2Ping(cl.NextSeq(), mid))
		if err != nil {
			return err
		}
		kt, slot, maxM := rep.Frame.DecodePing()
		fmt.Printf("v2 ping ok: model_id=%d active_slot=%d max_models=%d inline=%d stride=%d conf_th=%d ktime_ns=%d rtt=%s\n",
			mid, slot, maxM, rep.Frame.Body[10], rep.Frame.Body[11], rep.Frame.Body[12], kt, rep.RTT.Round(time.Microsecond))
		return nil

	case "stats":
		rep, err := cl.ExchangeContext(ctx, wire.NewV2Stats(cl.NextSeq(), mid))
		if err != nil {
			return err
		}
		st := rep.Frame.DecodeStats()
		fmt.Printf("v2 in-band stats: rx_valid=%d tx_ok=%d policy_drop=%d inline_allow=%d inline_drop=%d tail_calls=%d weight_upd=%d flow_pkts=%d ring_emit=%d rtt=%s\n",
			st.RxValid, st.TxOK, st.PolicyDrop, st.InlineAllow, st.InlineDrop, st.TailCalls, st.WeightUpdate, st.FlowPackets, st.RingEmit, rep.RTT.Round(time.Microsecond))
		return nil

	case "delta":
		if *neuron >= wire.V2OutDim {
			return errUsage("--neuron %d out of range [0..%d]", *neuron, wire.V2OutDim-1)
		}
		if *weightDelta < -127 || *weightDelta > 127 {
			return errUsage("--weight-delta %d out of range [-127..127]", *weightDelta)
		}
		if *updateSeq == 0 {
			return errUsage("--update-seq must be > 0")
		}
		k0, k1, err := authFlags.resolve()
		if err != nil {
			return err
		}
		var dw3 [16]int8
		for j := range dw3 {
			dw3[j] = int8(*weightDelta)
		}
		rep, err := cl.ExchangeContext(ctx, wire.NewV2WeightDelta(
			cl.NextSeq(), mid, k0, k1, uint32(*updateSeq), uint8(*neuron), dw3, int32(*biasDelta),
		))
		if err != nil {
			return err
		}
		fmt.Printf("v2 SipHash weight_delta applied: model_id=%d new_slot=%d neuron=%d update_seq=%d rtt=%s\n",
			mid, rep.Frame.Body[0], rep.Frame.Body[1], *updateSeq, rep.RTT.Round(time.Microsecond))
		return nil

	case "policy-set":
		if *updateSeq == 0 {
			return errUsage("--update-seq must be > 0")
		}
		if *evalStride == 0 || *evalStride > 255 {
			return errUsage("--eval-stride %d out of range [1..255]", *evalStride)
		}
		if *confThreshold > 255 {
			return errUsage("--conf-threshold %d out of range [0..255]", *confThreshold)
		}
		if *inlineModelID >= wire.V2MaxModels {
			return errUsage("--inline-model-id %d out of range [0..%d]", *inlineModelID, wire.V2MaxModels-1)
		}
		k0, k1, err := authFlags.resolve()
		if err != nil {
			return err
		}
		rep, err := cl.ExchangeContext(ctx, wire.NewV2PolicySet(
			cl.NextSeq(), mid, k0, k1, uint32(*updateSeq), uint32(*policyMask),
			*inlineEnforce, uint8(*evalStride), uint8(*confThreshold), uint8(*inlineModelID),
		))
		if err != nil {
			return err
		}
		fmt.Printf("v2 SipHash policy_set applied: model_id=%d inline=%d stride=%d conf_th=%d inline_model=%d mask=0x%x update_seq=%d rtt=%s\n",
			mid, rep.Frame.Body[0], rep.Frame.Body[1], rep.Frame.Body[2], rep.Frame.Body[3], *policyMask, *updateSeq, rep.RTT.Round(time.Microsecond))
		return nil

	case "flow-reset":
		if *updateSeq == 0 {
			return errUsage("--update-seq must be > 0")
		}
		k0, k1, err := authFlags.resolve()
		if err != nil {
			return err
		}
		var ip net.IP
		if *targetIP != "" {
			ip = net.ParseIP(strings.TrimSpace(*targetIP))
			if ip == nil {
				return errUsage("--target-ip: invalid IP address %q", *targetIP)
			}
		}
		rep, err := cl.ExchangeContext(ctx, wire.NewV2FlowReset(cl.NextSeq(), mid, k0, k1, uint32(*updateSeq), ip))
		if err != nil {
			return err
		}
		fmt.Printf("v2 SipHash flow_reset applied: target=%q update_seq=%d ok=%d rtt=%s\n",
			*targetIP, *updateSeq, rep.Frame.Body[0], rep.RTT.Round(time.Microsecond))
		return nil

	case "flow":
		var ip net.IP
		if *targetIP != "" {
			ip = net.ParseIP(strings.TrimSpace(*targetIP))
			if ip == nil {
				return errUsage("--target-ip: invalid IP address %q", *targetIP)
			}
		}
		rep, err := cl.ExchangeContext(ctx, wire.NewV2FlowInfer(cl.NextSeq(), mid, ip))
		if err != nil {
			return err
		}
		item := rep.Frame.DecodeInferResults()[0]
		fsumm := rep.Frame.DecodeFlowSummary()
		fmt.Printf("v2 flow_infer: pred=%d(%s) conf=%d/255 logits=%v flow_pkts=%d flow_bytes=%d ewma_iat_us=%d ewma_len=%d port_changes=%d rtt=%s\n",
			item.PredClass, nn.V2ClassNameForType(normType, item.PredClass), item.Confidence, item.Logits,
			fsumm.Packets, fsumm.Bytes, fsumm.EwmaIATUs, fsumm.EwmaLen, fsumm.PortChanges,
			rep.RTT.Round(time.Microsecond))
		return nil

	case "infer", "policy":
		if *floatInputStr != "" {
			vals, err := parseFloat64Vec(*floatInputStr, nn.V2InDim)
			if err != nil {
				return errUsage("%v", err)
			}
			sc, err := nn.LoadScalerJSON(*scalerPath)
			if err != nil {
				return err
			}
			qVec, err := sc.TransformV2(vals)
			if err != nil {
				return err
			}
			var req wire.V2Frame
			if *op == "policy" {
				req = wire.NewV2PolicyEnforce(cl.NextSeq(), mid, qVec)
			} else {
				req = wire.NewV2Infer(cl.NextSeq(), mid, qVec)
			}
			rep, err := cl.ExchangeContext(ctx, req)
			if err != nil {
				return err
			}
			item := rep.Frame.DecodeInferResults()[0]
			if refModel != nil {
				wantL, wantP, wantC := refModel.Forward(qVec, luts)
				if item.Logits != wantL || item.PredClass != wantP || item.Confidence != wantC {
					return fmt.Errorf("v2 float-input mismatch: got=(%v,p=%d,c=%d) ref=(%v,p=%d,c=%d)",
						item.Logits, item.PredClass, item.Confidence, wantL, wantP, wantC)
				}
			}
			if *op == "policy" {
				fmt.Printf("v2 policy allowed (float-input): model=%d slot=%d pred=%d(%s) conf=%d/255 logits=%v rtt=%s\n",
					item.ModelID, item.ActiveSlot, item.PredClass, nn.V2ClassNameForType(normType, item.PredClass), item.Confidence, item.Logits, rep.RTT.Round(time.Microsecond))
			} else {
				fmt.Printf("v2 infer (float-input): model=%d slot=%d pred=%d(%s) conf=%d/255 logits=%v rtt=%s\n",
					item.ModelID, item.ActiveSlot, item.PredClass, nn.V2ClassNameForType(normType, item.PredClass), item.Confidence, item.Logits, rep.RTT.Round(time.Microsecond))
			}
			return nil
		}
		if *samplesPath == "" {
			return errUsage("--op %s requires --samples or --float-input", *op)
		}
		samples, err := nn.LoadV2SamplesJSON(*samplesPath)
		if err != nil {
			return err
		}
		if len(samples) == 0 {
			return fmt.Errorf("samples file %q contains 0 samples", *samplesPath)
		}
		if *op == "policy" {
			if *sampleIdx < 0 || *sampleIdx >= len(samples) {
				return errUsage("--sample-idx %d out of range [0..%d]", *sampleIdx, len(samples)-1)
			}
			s := samples[*sampleIdx]
			rep, err := cl.ExchangeContext(ctx, wire.NewV2PolicyEnforce(cl.NextSeq(), mid, s.Features))
			if err != nil {
				return err
			}
			item := rep.Frame.DecodeInferResults()[0]
			fmt.Printf("v2 policy allowed: sample=%d label=%d pred=%d(%s) conf=%d/255 rtt=%s\n",
				*sampleIdx, s.Label, item.PredClass, nn.V2ClassNameForType(normType, item.PredClass), item.Confidence, rep.RTT.Round(time.Microsecond))
			return nil
		}

		if flagPassed(fs, "sample-idx") {
			if *sampleIdx < 0 || *sampleIdx >= len(samples) {
				return errUsage("--sample-idx %d out of range [0..%d]", *sampleIdx, len(samples)-1)
			}
			s := samples[*sampleIdx]
			rep, err := cl.ExchangeContext(ctx, wire.NewV2Infer(cl.NextSeq(), mid, s.Features))
			if err != nil {
				return err
			}
			item := rep.Frame.DecodeInferResults()[0]
			if refModel != nil {
				wantOut, wantPred, wantConf := refModel.Forward(s.Features, luts)
				if item.Logits != wantOut || item.PredClass != wantPred || item.Confidence != wantConf {
					return fmt.Errorf("v2 parity mismatch: kernel=(%v,%d,%d) ref=(%v,%d,%d)",
						item.Logits, item.PredClass, item.Confidence, wantOut, wantPred, wantConf)
				}
			}
			fmt.Printf("v2 infer: model=%d slot=%d label=%d pred=%d(%s) conf=%d/255 logits=%v rtt=%s\n",
				item.ModelID, item.ActiveSlot, s.Label, item.PredClass, nn.V2ClassNameForType(normType, item.PredClass), item.Confidence, item.Logits, rep.RTT.Round(time.Microsecond))
			return nil
		}

		correct := 0
		for i, s := range samples {
			rep, err := cl.ExchangeContext(ctx, wire.NewV2Infer(cl.NextSeq(), mid, s.Features))
			if err != nil {
				return fmt.Errorf("sample %d: %w", i, err)
			}
			item := rep.Frame.DecodeInferResults()[0]
			if refModel != nil {
				wantOut, wantPred, wantConf := refModel.Forward(s.Features, luts)
				if item.Logits != wantOut || item.PredClass != wantPred || item.Confidence != wantConf {
					return fmt.Errorf("sample %d parity mismatch: kernel=(%v,%d,%d) ref=(%v,%d,%d)",
						i, item.Logits, item.PredClass, item.Confidence, wantOut, wantPred, wantConf)
				}
			}
			if int(item.PredClass) == s.Label {
				correct++
			}
		}
		fmt.Printf("v2 classified %d/%d samples correctly (%.1f%% accuracy, model=%d, bit-exact parity=%v)\n",
			correct, len(samples), 100.0*float64(correct)/float64(len(samples)), mid, refModel != nil)
		return nil

	case "batch":
		if *samplesPath == "" {
			return errUsage("--op batch requires --samples")
		}
		samples, err := nn.LoadV2SamplesJSON(*samplesPath)
		if err != nil {
			return err
		}
		n := *batchLen
		if n < 1 || n > wire.V2MaxBatch {
			return errUsage("--batch-len must be 1..%d", wire.V2MaxBatch)
		}
		if len(samples) < n {
			return fmt.Errorf("not enough samples (%d) for batch-len %d", len(samples), n)
		}
		inputs := make([][wire.V2InDim]int8, n)
		for i := 0; i < n; i++ {
			inputs[i] = samples[i].Features
		}
		rep, err := cl.ExchangeContext(ctx, wire.NewV2BatchInfer(cl.NextSeq(), mid, inputs))
		if err != nil {
			return err
		}
		items := rep.Frame.DecodeInferResults()
		if len(items) != n {
			return fmt.Errorf("expected %d batch results, got %d", n, len(items))
		}
		for i, item := range items {
			if refModel != nil {
				wantOut, wantPred, wantConf := refModel.Forward(inputs[i], luts)
				if item.Logits != wantOut || item.PredClass != wantPred || item.Confidence != wantConf {
					return fmt.Errorf("batch[%d] mismatch: kernel=(%v,%d,%d) ref=(%v,%d,%d)",
						i, item.Logits, item.PredClass, item.Confidence, wantOut, wantPred, wantConf)
				}
			}
		}
		fmt.Printf("v2 batch_infer ok: batch=%d (%d MACs in 1 packet) model=%d bit-exact=%v rtt=%s\n",
			n, n*2688, mid, refModel != nil, rep.RTT.Round(time.Microsecond))
		return nil

	default:
		return errUsage("unknown --op %q", *op)
	}
}

func cmdV2Swap(args []string) error {
	fs := flag.NewFlagSet("v2-swap", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	modelID := fs.Uint("model-id", 0, "target model_id (0..7)")
	weightsPath := fs.String("weights", "", "path to new v2 model JSON (required)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *weightsPath == "" {
		return errUsage("v2-swap requires --weights")
	}
	if *modelID >= wire.V2MaxModels {
		return errUsage("--model-id %d out of range [0..%d]", *modelID, wire.V2MaxModels-1)
	}
	m, err := nn.LoadV2JSON(*weightsPath)
	if err != nil {
		return err
	}
	slot, err := synbpf.HotSwapV2Pinned(*pinDir, uint8(*modelID), m)
	if err != nil {
		return err
	}
	fmt.Printf("atomically hot-swapped v2 model_id=%d from %s (active_slot=%d)\n", *modelID, *weightsPath, slot)
	return nil
}

func cmdV2Stats(args []string) error {
	fs := flag.NewFlagSet("v2-stats", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	st, err := synbpf.ReadV2StatsPinned(*pinDir)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	fmt.Printf("rx_valid=%d tx_ok=%d policy_drop=%d inline_allow=%d inline_drop=%d allowlist_pass=%d tail_calls=%d weight_upd=%d policy_set=%d flow_reset=%d auth_fail=%d flow_pkts=%d ring_emit=%d ring_drop=%d ring_drop_swarm=%d ring_drop_fwd=%d flow_err=%d xdp_fwd=%d fib_hit=%d fib_fb=%d err=%d\n",
		st.RxValid, st.TxOK, st.PolicyDrop, st.InlineAllow, st.InlineDrop, st.AllowlistPass, st.TailCalls, st.WeightUpdate, st.PolicySet, st.FlowReset, st.AuthFail, st.FlowPackets, st.RingEmit, st.RingDrop, st.RingDropSwarm, st.RingDropFwd, st.FlowErr, st.XDPForward, st.FIBHits, st.FIBFallback, st.Err)
	return nil
}

func cmdV2Allowlist(args []string) error {
	fs := flag.NewFlagSet("v2-allowlist", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory containing v2_allow4_map and v2_allow6_map")
	op := fs.String("op", "list", "operation: add, del, or list")
	cidr := fs.String("cidr", "", "IPv4 or IPv6 CIDR (or bare IP) for --op add / del")
	asJSON := fs.Bool("json", false, "output JSON (for --op list)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(*op)) {
	case "add":
		if strings.TrimSpace(*cidr) == "" {
			return errUsage("v2-allowlist --op add requires --cidr")
		}
		canon, err := synbpf.AddAllowlistCIDRPinned(*pinDir, *cidr)
		if err != nil {
			return err
		}
		fmt.Printf("added allowlist CIDR %s to %s\n", canon, *pinDir)
		return nil
	case "del", "delete", "rm":
		if strings.TrimSpace(*cidr) == "" {
			return errUsage("v2-allowlist --op del requires --cidr")
		}
		canon, err := synbpf.DelAllowlistCIDRPinned(*pinDir, *cidr)
		if err != nil {
			return err
		}
		fmt.Printf("removed allowlist CIDR %s from %s\n", canon, *pinDir)
		return nil
	case "list":
		cidrs, err := synbpf.ListAllowlistCIDRsPinned(*pinDir)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(cidrs)
		}
		if len(cidrs) == 0 {
			fmt.Println("(allowlist empty)")
			return nil
		}
		for _, c := range cidrs {
			fmt.Println(c)
		}
		return nil
	default:
		return errUsage("unknown v2-allowlist --op %q (want add, del, or list)", *op)
	}
}

func cmdV2Flows(args []string) error {
	fs := flag.NewFlagSet("v2-flows", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	dataType := fs.String("data-type", nn.DatasetTypeNetwork, "class label display taxonomy: network or ai_attacker")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	normType, err := nn.NormalizeDatasetType(*dataType)
	if err != nil {
		return errUsage("--data-type: %v", err)
	}
	flows, err := synbpf.ReadV2FlowsPinned(*pinDir)
	if err != nil {
		return err
	}
	if normType != nn.DatasetTypeNetwork {
		for i := range flows {
			flows[i].PredName = nn.V2ClassNameForType(normType, flows[i].LastPred)
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(flows)
	}
	if len(flows) == 0 {
		fmt.Println("(no tracked flows)")
		return nil
	}
	for _, f := range flows {
		fmt.Printf("flow=%-15s pkts=%-5d bytes=%-7d ewma_iat_us=%-7d ewma_len=%-4d port_changes=%-3d verdict=%-5s pred=%d(%s) conf=%d/255\n",
			f.SrcIP, f.Packets, f.Bytes, f.EwmaIATUs, f.EwmaLen, f.PortChanges, f.Verdict, f.LastPred, f.PredName, f.LastConf)
	}
	return nil
}

func cmdV2Watch(args []string) error {
	fs := flag.NewFlagSet("v2-watch", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	dataType := fs.String("data-type", nn.DatasetTypeNetwork, "class label display taxonomy: network or ai_attacker")
	count := fs.Int("count", 0, "stop after N events")
	timeout := fs.Duration("timeout", 0, "optional timeout")
	asJSON := fs.Bool("json", false, "output NDJSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	normType, err := nn.NormalizeDatasetType(*dataType)
	if err != nil {
		return errUsage("--data-type: %v", err)
	}
	if *count < 0 {
		return errUsage("--count must be >= 0")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if *timeout > 0 {
		var tcancel context.CancelFunc
		ctx, tcancel = context.WithTimeout(ctx, *timeout)
		defer tcancel()
	}

	enc := json.NewEncoder(os.Stdout)
	seen := 0
	var writeErr error
	err = synbpf.WatchV2Events(ctx, *pinDir, func(ev synbpf.V2Event) bool {
		if normType != nn.DatasetTypeNetwork {
			ev.PredName = nn.V2ClassNameForType(normType, ev.PredClass)
		}
		seen++
		if *asJSON {
			if err := enc.Encode(ev); err != nil {
				writeErr = err
				return false
			}
		} else {
			fmt.Printf("ts=%d src=%s:%d seq=%d action=%s model=%d slot=%d pred=%d(%s) conf=%d/255\n",
				ev.TimestampNS, ev.SrcIP, ev.SrcPort, ev.Seq, ev.ActionName, ev.ModelID, ev.ActiveSlot, ev.PredClass, ev.PredName, ev.Confidence)
		}
		return *count <= 0 || seen < *count
	})
	if err != nil {
		return err
	}
	if writeErr != nil {
		return fmt.Errorf("encode v2-watch event: %w", writeErr)
	}
	if *count > 0 && seen < *count {
		return fmt.Errorf("v2-watch received %d/%d events", seen, *count)
	}
	return nil
}

// cmdV2Adapt runs a closed-loop Observe(ringbuf) -> Decide -> Act(SipHash OP_WEIGHT_DELTA) controller.
func cmdV2Adapt(args []string) error {
	fs := flag.NewFlagSet("v2-adapt", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory for v2_events_rb")
	addr := fs.String("addr", fmt.Sprintf("10.99.4.2:%d", wire.V2DefaultPort), "target v2 XDP UDP address for authenticated control frames")
	authFlags := bindAuthKeyFlags(fs)
	modelID := fs.Uint("model-id", 0, "model_id to adapt")
	triggerAction := fs.String("trigger-action", "inline_drop", "ringbuf action name that triggers adaptation")
	targetNeuron := fs.Uint("target-neuron", 0, "Layer-3 neuron to reinforce when triggered")
	biasDelta := fs.Int("bias-delta", 250000, "signed bias delta to push via SipHash OP_WEIGHT_DELTA")
	startUpdateSeq := fs.Uint("start-update-seq", 100, "starting monotonic update_seq")
	maxUpdates := fs.Int("max-updates", 1, "exit cleanly after pushing N adaptations (0 = run until signal)")
	timeout := fs.Duration("timeout", 10*time.Second, "max wait duration")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *modelID >= wire.V2MaxModels {
		return errUsage("--model-id %d out of range [0..%d]", *modelID, wire.V2MaxModels-1)
	}
	if *targetNeuron >= wire.V2OutDim {
		return errUsage("--target-neuron %d out of range [0..%d]", *targetNeuron, wire.V2OutDim-1)
	}
	if *startUpdateSeq == 0 {
		return errUsage("--start-update-seq must be > 0")
	}

	k0, k1, err := authFlags.resolve()
	if err != nil {
		return err
	}
	cl, err := client.DialV2(*addr, 250*time.Millisecond, 3, 1)
	if err != nil {
		return err
	}
	defer cl.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if *timeout > 0 {
		var tcancel context.CancelFunc
		ctx, tcancel = context.WithTimeout(ctx, *timeout)
		defer tcancel()
	}

	updSeq := uint32(*startUpdateSeq)
	applied := 0
	var adaptErr error
	var dw3 [16]int8

	err = synbpf.WatchV2Events(ctx, *pinDir, func(ev synbpf.V2Event) bool {
		if ev.ActionName != *triggerAction {
			return true
		}
		frame := wire.NewV2WeightDelta(cl.NextSeq(), uint8(*modelID), k0, k1, updSeq, uint8(*targetNeuron), dw3, int32(*biasDelta))
		rep, exErr := cl.ExchangeContext(ctx, frame)
		if exErr != nil {
			adaptErr = fmt.Errorf("closed-loop OP_WEIGHT_DELTA failed: %w", exErr)
			return false
		}
		applied++
		fmt.Printf("v2-adapt triggered by %s (src=%s pred=%s conf=%d/255) -> pushed SipHash OP_WEIGHT_DELTA(upd_seq=%d neuron=%d new_slot=%d rtt=%s)\n",
			ev.ActionName, ev.SrcIP, ev.PredName, ev.Confidence, updSeq, *targetNeuron, rep.Frame.Body[0], rep.RTT.Round(time.Microsecond))
		updSeq++
		return *maxUpdates <= 0 || applied < *maxUpdates
	})
	if err != nil {
		return err
	}
	if adaptErr != nil {
		return adaptErr
	}
	if *maxUpdates > 0 && applied < *maxUpdates {
		return fmt.Errorf("v2-adapt applied %d/%d updates before timeout", applied, *maxUpdates)
	}
	return nil
}

func cmdV2Bench(args []string) error {
	fs := flag.NewFlagSet("v2-bench", flag.ContinueOnError)
	addr := fs.String("addr", fmt.Sprintf("10.99.4.2:%d", wire.V2DefaultPort), "target IPv4 UDP address")
	count := fs.Int("count", 1000, "number of UDP packets to send")
	warmup := fs.Int("warmup", 50, "warmup packets")
	batchLen := fs.Int("batch-len", 1, "inferences per UDP packet (1..4)")
	samplesPath := fs.String("samples", "testdata/v2_samples.json", "v2 samples JSON")
	label := fs.String("label", "v2-bench", "display label")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *count <= 0 {
		return errUsage("--count must be > 0")
	}
	if *warmup < 0 {
		return errUsage("--warmup must be >= 0")
	}
	samples, err := nn.LoadV2SamplesJSON(*samplesPath)
	if err != nil {
		return err
	}
	if len(samples) == 0 {
		return fmt.Errorf("samples file %q contains 0 samples", *samplesPath)
	}
	n := *batchLen
	if n < 1 || n > wire.V2MaxBatch {
		return errUsage("--batch-len must be 1..%d", wire.V2MaxBatch)
	}
	inputs := make([][wire.V2InDim]int8, n)
	for i := 0; i < n; i++ {
		inputs[i] = samples[i%len(samples)].Features
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cl, err := client.DialV2(*addr, 200*time.Millisecond, 3, 1)
	if err != nil {
		return err
	}
	defer cl.Close()

	makeReq := func(seq uint32) wire.V2Frame {
		if n == 1 {
			return wire.NewV2Infer(seq, 0, inputs[0])
		}
		return wire.NewV2BatchInfer(seq, 0, inputs)
	}

	for i := 0; i < *warmup; i++ {
		if _, err := cl.ExchangeContext(ctx, makeReq(cl.NextSeq())); err != nil {
			return fmt.Errorf("warmup: %w", err)
		}
	}

	rtts := make([]time.Duration, 0, *count)
	start := time.Now()
	for i := 0; i < *count; i++ {
		rep, err := cl.ExchangeContext(ctx, makeReq(cl.NextSeq()))
		if err != nil {
			return fmt.Errorf("req %d: %w", i, err)
		}
		rtts = append(rtts, rep.RTT)
	}
	elapsed := time.Since(start)
	if elapsed <= 0 {
		elapsed = time.Nanosecond
	}
	slices.Sort(rtts)
	pct := func(p float64) time.Duration {
		return rtts[int(float64(len(rtts)-1)*p)]
	}
	pps := float64(*count) / elapsed.Seconds()
	ips := pps * float64(n)
	macsPerSec := ips * 2688.0 / 1e6

	fmt.Printf("%-18s pkts=%d batch=%d pps=%.0f infer/s=%.0f MMAC/s=%.1f p50=%s p95=%s p99=%s\n",
		*label, *count, n, pps, ips, macsPerSec,
		pct(0.50).Round(time.Microsecond),
		pct(0.95).Round(time.Microsecond),
		pct(0.99).Round(time.Microsecond))
	return nil
}

func flagPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
