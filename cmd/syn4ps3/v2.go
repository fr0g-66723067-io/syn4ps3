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
	"strconv"
	"strings"
	"syscall"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func cmdV2Train(args []string) error {
	fs := flag.NewFlagSet("v2-train", flag.ContinueOnError)
	seed := fs.Int64("seed", 2026, "deterministic RNG seed")
	epochs := fs.Int("epochs", 200, "training epochs")
	outWeights := fs.String("out-weights", "testdata/v2_weights_0.json", "output quantized v2 model JSON")
	outSamples := fs.String("out-samples", "testdata/v2_samples.json", "output 8-class labeled samples JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	rep, err := nn.TrainV2AndQuantize(*seed, *epochs)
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

	fmt.Printf("trained v2 64->32->16->8 residual GELU MLP (2,688 MACs, seed=%d epochs=%d train=%d test=%d)\n",
		*seed, *epochs, rep.TrainSamples, rep.TestSamples)
	fmt.Printf("accuracy: float=%.2f%% quantized_int8=%.2f%% (shifts=%d,%d,%d flags=0x%x)\n",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3, rep.Model.Flags)
	fmt.Printf("wrote %s (and %s)\n", *outWeights, *outSamples)
	return nil
}

func cmdV2Serve(args []string) error {
	fs := flag.NewFlagSet("v2-serve", flag.ContinueOnError)
	iface := fs.String("iface", "", "network interface to attach v2 XDP engine (required)")
	mode := fs.String("mode", "driver", "XDP attach mode: driver, generic, or auto")
	model0 := fs.String("model0", "", "path to model_id=0 weights JSON (required)")
	model1 := fs.String("model1", "", "optional path to model_id=1 weights JSON")
	policyMask := fs.Uint("policy-mask", 0x02, "bitmask of pred_class (0..7) to XDP_DROP under OP_POLICY_ENFORCE (default 0x02 = burst_ddos)")
	authToken := fs.Uint("auth-token", 0x53594E35, "32-bit auth token for OP_WEIGHT_DELTA online micro-updates")
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iface == "" || *model0 == "" {
		return fmt.Errorf("v2-serve requires --iface and --model0")
	}

	models := make(map[uint8]nn.V2Model)
	ctrls := make(map[uint8]synbpf.V2ModelCtrl)

	m0, err := nn.LoadV2JSON(*model0)
	if err != nil {
		return err
	}
	models[0] = m0
	ctrls[0] = synbpf.V2ModelCtrl{
		PolicyMask: uint32(*policyMask),
		AuthToken:  uint32(*authToken),
	}

	if *model1 != "" {
		m1, err := nn.LoadV2JSON(*model1)
		if err != nil {
			return err
		}
		models[1] = m1
		ctrls[1] = synbpf.V2ModelCtrl{
			PolicyMask: uint32(*policyMask),
			AuthToken:  uint32(*authToken),
		}
	}

	runner, err := synbpf.LoadAndAttachV2(*iface, *mode, *pinDir, models, ctrls)
	if err != nil {
		return err
	}
	defer func() {
		if st, err := runner.Stats(); err == nil {
			fmt.Printf("final v2 stats: rx_valid=%d tx_ok=%d policy_drop=%d tail_calls=%d weight_upd=%d auth_fail=%d flow_pkts=%d ring_emit=%d err=%d\n",
				st.RxValid, st.TxOK, st.PolicyDrop, st.TailCalls, st.WeightUpdate, st.AuthFail, st.FlowPackets, st.RingEmit, st.Err)
		}
		_ = runner.Close()
	}()

	fmt.Printf("syn4ps3 v2 XDP attached iface=%s mode=%s port=%d models=%d policy_mask=0x%x pin_dir=%s\n",
		*iface, *mode, wire.V2DefaultPort, len(models), *policyMask, *pinDir)

	sig := waitForSignal()
	fmt.Printf("received %s, detaching v2 XDP...\n", sig)
	return nil
}

func cmdV2Send(args []string) error {
	fs := flag.NewFlagSet("v2-send", flag.ContinueOnError)
	addr := fs.String("addr", fmt.Sprintf("10.99.4.2:%d", wire.V2DefaultPort), "target IPv4 UDP address")
	op := fs.String("op", "infer", "opcode: infer, batch, policy, flow, ping, stats, delta")
	modelID := fs.Uint("model-id", 0, "target model_id (0..7)")
	samplesPath := fs.String("samples", "", "JSON file of labeled 64-feature v2 samples")
	sampleIdx := fs.Int("sample-idx", 0, "single sample index from --samples (for infer/policy)")
	batchLen := fs.Int("batch-len", 4, "batch size (1..4) for --op batch")
	weightsPath := fs.String("weights", "", "optional v2 model JSON to assert bit-exact parity")
	targetIP := fs.String("target-ip", "", "target flow IPv4 for --op flow (empty = sender IP)")
	authToken := fs.Uint("auth-token", 0x53594E35, "32-bit auth token for --op delta")
	updateSeq := fs.Uint("update-seq", 1, "monotonic update sequence for --op delta")
	neuron := fs.Uint("neuron", 0, "Layer-3 output neuron (0..7) for --op delta")
	biasDelta := fs.Int("bias-delta", 0, "signed int32 bias delta for --op delta")
	weightDelta := fs.Int("weight-delta", 0, "uniform signed int8 weight delta applied to w3[neuron][0..15]")
	timeout := fs.Duration("timeout", 200*time.Millisecond, "per-attempt receive timeout")
	retries := fs.Int("retries", 3, "maximum retransmission count")
	if err := fs.Parse(args); err != nil {
		return err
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

	cl, err := client.DialV2(*addr, *timeout, *retries, 1)
	if err != nil {
		return err
	}
	defer cl.Close()

	mid := uint8(*modelID)

	switch *op {
	case "ping":
		rep, err := cl.Exchange(wire.NewV2Ping(cl.NextSeq(), mid))
		if err != nil {
			return err
		}
		kt, slot, maxM := rep.Frame.DecodePing()
		fmt.Printf("v2 ping ok: model_id=%d active_slot=%d max_models=%d ktime_ns=%d rtt=%s\n",
			mid, slot, maxM, kt, rep.RTT.Round(time.Microsecond))
		return nil

	case "stats":
		rep, err := cl.Exchange(wire.NewV2Stats(cl.NextSeq(), mid))
		if err != nil {
			return err
		}
		st := rep.Frame.DecodeStats()
		fmt.Printf("v2 in-band stats: rx_valid=%d tx_ok=%d policy_drop=%d tail_calls=%d weight_upd=%d flow_pkts=%d ring_emit=%d rtt=%s\n",
			st.RxValid, st.TxOK, st.PolicyDrop, st.TailCalls, st.WeightUpdate, st.FlowPackets, st.RingEmit, rep.RTT.Round(time.Microsecond))
		return nil

	case "delta":
		var dw3 [16]int8
		for j := range dw3 {
			dw3[j] = int8(*weightDelta)
		}
		rep, err := cl.Exchange(wire.NewV2WeightDelta(
			cl.NextSeq(), mid, uint32(*authToken), uint32(*updateSeq), uint8(*neuron), dw3, int32(*biasDelta),
		))
		if err != nil {
			return err
		}
		fmt.Printf("v2 weight_delta applied: model_id=%d new_slot=%d neuron=%d update_seq=%d rtt=%s\n",
			mid, rep.Frame.Body[0], rep.Frame.Body[1], *updateSeq, rep.RTT.Round(time.Microsecond))
		return nil

	case "flow":
		var ip net.IP
		if *targetIP != "" {
			ip = net.ParseIP(*targetIP)
		}
		rep, err := cl.Exchange(wire.NewV2FlowInfer(cl.NextSeq(), mid, ip))
		if err != nil {
			return err
		}
		item := rep.Frame.DecodeInferResults()[0]
		fsumm := rep.Frame.DecodeFlowSummary()
		fmt.Printf("v2 flow_infer: pred=%d(%s) conf=%d/255 logits=%v flow_pkts=%d flow_bytes=%d ewma_iat_us=%d ewma_len=%d port_changes=%d rtt=%s\n",
			item.PredClass, nn.V2ClassNames[item.PredClass], item.Confidence, item.Logits,
			fsumm.Packets, fsumm.Bytes, fsumm.EwmaIATUs, fsumm.EwmaLen, fsumm.PortChanges,
			rep.RTT.Round(time.Microsecond))
		return nil

	case "infer", "policy":
		if *samplesPath == "" {
			return fmt.Errorf("--op %s requires --samples", *op)
		}
		samples, err := nn.LoadV2SamplesJSON(*samplesPath)
		if err != nil {
			return err
		}
		if *op == "policy" {
			if *sampleIdx < 0 || *sampleIdx >= len(samples) {
				return fmt.Errorf("sample-idx %d out of range", *sampleIdx)
			}
			s := samples[*sampleIdx]
			rep, err := cl.Exchange(wire.NewV2PolicyEnforce(cl.NextSeq(), mid, s.Features))
			if err != nil {
				return err
			}
			item := rep.Frame.DecodeInferResults()[0]
			fmt.Printf("v2 policy allowed: sample=%d label=%d pred=%d(%s) conf=%d/255 rtt=%s\n",
				*sampleIdx, s.Label, item.PredClass, nn.V2ClassNames[item.PredClass], item.Confidence, rep.RTT.Round(time.Microsecond))
			return nil
		}

		// If --sample-idx >= 0 explicitly passed vs full batch eval:
		if flagPassed(fs, "sample-idx") {
			if *sampleIdx < 0 || *sampleIdx >= len(samples) {
				return fmt.Errorf("sample-idx %d out of range", *sampleIdx)
			}
			s := samples[*sampleIdx]
			rep, err := cl.Exchange(wire.NewV2Infer(cl.NextSeq(), mid, s.Features))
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
				item.ModelID, item.ActiveSlot, s.Label, item.PredClass, nn.V2ClassNames[item.PredClass], item.Confidence, item.Logits, rep.RTT.Round(time.Microsecond))
			return nil
		}

		correct := 0
		for i, s := range samples {
			rep, err := cl.Exchange(wire.NewV2Infer(cl.NextSeq(), mid, s.Features))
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
			return fmt.Errorf("--op batch requires --samples")
		}
		samples, err := nn.LoadV2SamplesJSON(*samplesPath)
		if err != nil {
			return err
		}
		n := *batchLen
		if n < 1 || n > wire.V2MaxBatch {
			return fmt.Errorf("batch-len must be 1..%d", wire.V2MaxBatch)
		}
		if len(samples) < n {
			return fmt.Errorf("not enough samples (%d) for batch-len %d", len(samples), n)
		}
		inputs := make([][wire.V2InDim]int8, n)
		for i := 0; i < n; i++ {
			inputs[i] = samples[i].Features
		}
		rep, err := cl.Exchange(wire.NewV2BatchInfer(cl.NextSeq(), mid, inputs))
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
		return fmt.Errorf("unknown --op %q", *op)
	}
}

func cmdV2Swap(args []string) error {
	fs := flag.NewFlagSet("v2-swap", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	modelID := fs.Uint("model-id", 0, "target model_id (0..7)")
	weightsPath := fs.String("weights", "", "path to new v2 model JSON (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *weightsPath == "" {
		return fmt.Errorf("v2-swap requires --weights")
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := synbpf.ReadV2StatsPinned(*pinDir)
	if err != nil {
		return err
	}
	fmt.Printf("rx_valid=%d tx_ok=%d policy_drop=%d tail_calls=%d weight_upd=%d auth_fail=%d flow_pkts=%d ring_emit=%d ring_drop=%d err=%d\n",
		st.RxValid, st.TxOK, st.PolicyDrop, st.TailCalls, st.WeightUpdate, st.AuthFail, st.FlowPackets, st.RingEmit, st.RingDrop, st.Err)
	return nil
}

func cmdV2Watch(args []string) error {
	fs := flag.NewFlagSet("v2-watch", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_v2", "bpffs pin directory")
	count := fs.Int("count", 0, "stop after N events")
	timeout := fs.Duration("timeout", 0, "optional timeout")
	asJSON := fs.Bool("json", false, "output NDJSON")
	if err := fs.Parse(args); err != nil {
		return err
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
	err := synbpf.WatchV2Events(ctx, *pinDir, func(ev synbpf.V2Event) bool {
		seen++
		if *asJSON {
			_ = enc.Encode(ev)
		} else {
			fmt.Printf("ts=%d src=%s:%d seq=%d action=%s model=%d slot=%d pred=%d(%s) conf=%d/255\n",
				ev.TimestampNS, ev.SrcIP, ev.SrcPort, ev.Seq, ev.ActionName, ev.ModelID, ev.ActiveSlot, ev.PredClass, ev.PredName, ev.Confidence)
		}
		return *count <= 0 || seen < *count
	})
	if err != nil {
		return err
	}
	if *count > 0 && seen < *count {
		return fmt.Errorf("v2-watch received %d/%d events", seen, *count)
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	samples, err := nn.LoadV2SamplesJSON(*samplesPath)
	if err != nil {
		return err
	}
	n := *batchLen
	if n < 1 || n > wire.V2MaxBatch {
		return fmt.Errorf("batch-len must be 1..%d", wire.V2MaxBatch)
	}
	inputs := make([][wire.V2InDim]int8, n)
	for i := 0; i < n; i++ {
		inputs[i] = samples[i%len(samples)].Features
	}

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
		if _, err := cl.Exchange(makeReq(cl.NextSeq())); err != nil {
			return fmt.Errorf("warmup: %w", err)
		}
	}

	rtts := make([]time.Duration, 0, *count)
	start := time.Now()
	for i := 0; i < *count; i++ {
		rep, err := cl.Exchange(makeReq(cl.NextSeq()))
		if err != nil {
			return fmt.Errorf("req %d: %w", i, err)
		}
		rtts = append(rtts, rep.RTT)
	}
	elapsed := time.Since(start)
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

// Unused import guard for strconv/strings kept clean
var _ = strconv.Itoa
var _ = strings.TrimSpace
