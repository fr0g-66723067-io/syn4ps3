package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/bench"
	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/server"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:], false)
	case "serve-stage1":
		err = cmdServeStage1(os.Args[2:])
	case "serve-stage2":
		err = cmdServe(os.Args[2:], true)
	case "serve-udp":
		err = cmdServeUDP(os.Args[2:])
	case "stub":
		err = cmdStub(os.Args[2:])
	case "send":
		err = cmdSend(os.Args[2:])
	case "bench":
		err = cmdBench(os.Args[2:])
	case "train":
		err = cmdTrain(os.Args[2:])
	case "swap":
		err = cmdSwap(os.Args[2:])
	case "stats":
		err = cmdStats(os.Args[2:])
	case "watch":
		err = cmdWatch(os.Args[2:])
	case "probe":
		err = cmdProbe(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "v2-train":
		err = cmdV2Train(os.Args[2:])
	case "v2-train-flow":
		err = cmdV2TrainFlow(os.Args[2:])
	case "v2-train-swarm":
		err = cmdV2TrainSwarm(os.Args[2:])
	case "v2-serve":
		err = cmdV2Serve(os.Args[2:])
	case "v2-send":
		err = cmdV2Send(os.Args[2:])
	case "v2-swap":
		err = cmdV2Swap(os.Args[2:])
	case "v2-stats":
		err = cmdV2Stats(os.Args[2:])
	case "v2-flows":
		err = cmdV2Flows(os.Args[2:])
	case "v2-watch":
		err = cmdV2Watch(os.Args[2:])
	case "v2-adapt":
		err = cmdV2Adapt(os.Args[2:])
	case "v2-bench":
		err = cmdV2Bench(os.Args[2:])
	case "swarm-node":
		err = cmdSwarmNode(os.Args[2:])
	case "swarm-exec":
		err = cmdSwarmExec(os.Args[2:])
	case "mcp-serve":
		err = cmdMCPServe(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: syn4ps3 <serve|serve-stage1|serve-stage2|serve-udp|stub|send|bench|train|swap|stats|watch|probe|verify> [flags]")
}

func waitForSignal() os.Signal {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	return <-sigCh
}

func cmdServe(args []string, stage2 bool) error {
	name := "serve"
	if stage2 {
		name = "serve-stage2"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	iface := fs.String("iface", "", "network interface to attach XDP program (required)")
	mode := fs.String("mode", "generic", "XDP attach mode: generic, driver, offload, or auto")
	weightsPath := fs.String("weights", "", "path to quantized MLP weights JSON (required)")
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3", "bpffs pin directory for hot-swap/stats/ringbuf (empty disables)")
	telemetry := fs.Bool("telemetry", true, "enable asynchronous BPF_MAP_TYPE_RINGBUF telemetry emission")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iface == "" || *weightsPath == "" {
		return fmt.Errorf("%s requires --iface and --weights", name)
	}

	model, err := nn.LoadJSON(*weightsPath)
	if err != nil {
		return err
	}

	if *mode == "offload" {
		if stage2 {
			return fmt.Errorf("serve-stage2 does not support hardware offload mode")
		}
		offRunner, err := synbpf.LoadAndAttachOffload(*iface, *pinDir, model)
		if err != nil {
			return err
		}
		defer func() {
			if err := offRunner.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
			}
		}()
		fmt.Printf("syn4ps3 hardware-offload XDP attached iface=%s mode=offload port=%d pin_dir=%s\n",
			*iface, wire.DefaultPort, *pinDir)
		sig := waitForSignal()
		fmt.Printf("received %s, detaching offloaded XDP...\n", sig)
		return nil
	}

	var runner *synbpf.Runner
	if stage2 {
		runner, err = synbpf.LoadAndAttachStage2(*iface, *mode, *pinDir, model, *telemetry)
	} else {
		runner, err = synbpf.LoadAndAttach(*iface, *mode, *pinDir, model, *telemetry)
	}
	if err != nil {
		return err
	}
	defer func() {
		if st, err := runner.Stats(); err == nil {
			fmt.Printf("final stats: rx_valid=%d tx_ok=%d drop_dup=%d replay_dup=%d chain_fwd=%d ring_emit=%d ring_drop=%d pass_other=%d err_map=%d active_slot=%d\n",
				st.RxValid, st.TxOK, st.DropDup, st.ReplayDup, st.ChainFwd, st.RingEmit, st.RingDrop, st.PassOther, st.ErrMap, st.ActiveSlot)
		}
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	fmt.Printf("syn4ps3 %s attached iface=%s mode=%s port=%d telemetry=%v pin_dir=%s\n",
		name, *iface, *mode, wire.DefaultPort, *telemetry, *pinDir)

	sig := waitForSignal()
	fmt.Printf("received %s, detaching XDP...\n", sig)
	return nil
}

func cmdServeStage1(args []string) error {
	fs := flag.NewFlagSet("serve-stage1", flag.ContinueOnError)
	inIface := fs.String("in-iface", "", "client-facing ingress interface (required)")
	outIface := fs.String("out-iface", "", "Node-B-facing egress interface (required)")
	mode := fs.String("mode", "generic", "XDP attach mode: generic, driver, or auto")
	weightsPath := fs.String("weights", "", "path to quantized MLP weights JSON (required)")
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_stage1", "bpffs pin directory")
	telemetry := fs.Bool("telemetry", true, "enable asynchronous BPF_MAP_TYPE_RINGBUF telemetry emission")
	localInIP := fs.String("local-in-ip", "", "Node A IPv4 on in-iface (required)")
	localOutIP := fs.String("local-out-ip", "", "Node A IPv4 on out-iface (required)")
	nextIP := fs.String("next-ip", "", "Node B IPv4 address (required)")
	nextMAC := fs.String("next-mac", "", "Node B MAC address (required)")
	clientMAC := fs.String("client-mac", "", "Client MAC address on in-iface segment (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inIface == "" || *outIface == "" || *weightsPath == "" ||
		*localInIP == "" || *localOutIP == "" || *nextIP == "" ||
		*nextMAC == "" || *clientMAC == "" {
		return fmt.Errorf("serve-stage1 requires --in-iface, --out-iface, --weights, --local-in-ip, --local-out-ip, --next-ip, --next-mac, --client-mac")
	}

	model, err := nn.LoadJSON(*weightsPath)
	if err != nil {
		return err
	}
	nMAC, err := net.ParseMAC(*nextMAC)
	if err != nil {
		return fmt.Errorf("parse --next-mac: %w", err)
	}
	cMAC, err := net.ParseMAC(*clientMAC)
	if err != nil {
		return fmt.Errorf("parse --client-mac: %w", err)
	}

	cfg := synbpf.ChainConfig{
		InIface:    *inIface,
		OutIface:   *outIface,
		LocalInIP:  net.ParseIP(*localInIP),
		LocalOutIP: net.ParseIP(*localOutIP),
		NextIP:     net.ParseIP(*nextIP),
		NextMAC:    nMAC,
		ClientMAC:  cMAC,
	}

	runner, err := synbpf.LoadAndAttachStage1(cfg, *mode, *pinDir, model, *telemetry)
	if err != nil {
		return err
	}
	defer func() {
		if st, err := runner.Stats(); err == nil {
			fmt.Printf("final stage1 stats: rx_valid=%d chain_fwd=%d tx_ok=%d ring_emit=%d ring_drop=%d drop_dup=%d pass_other=%d err_map=%d active_slot=%d\n",
				st.RxValid, st.ChainFwd, st.TxOK, st.RingEmit, st.RingDrop, st.DropDup, st.PassOther, st.ErrMap, st.ActiveSlot)
		}
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	fmt.Printf("syn4ps3 stage1 attached in=%s out=%s mode=%s next=%s telemetry=%v pin_dir=%s\n",
		*inIface, *outIface, *mode, *nextIP, *telemetry, *pinDir)

	sig := waitForSignal()
	fmt.Printf("received %s, detaching stage1 XDP...\n", sig)
	return nil
}

func cmdServeUDP(args []string) error {
	fs := flag.NewFlagSet("serve-udp", flag.ContinueOnError)
	listen := fs.String("listen", fmt.Sprintf("0.0.0.0:%d", wire.DefaultPort), "IPv4 UDP listen address")
	weightsPath := fs.String("weights", "", "path to quantized MLP weights JSON (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *weightsPath == "" {
		return fmt.Errorf("serve-udp requires --weights")
	}

	model, err := nn.LoadJSON(*weightsPath)
	if err != nil {
		return err
	}
	srv, err := server.ListenUDP(*listen, model)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	fmt.Printf("syn4ps3 userspace UDP baseline listening on %s\n", *listen)
	if err := srv.Serve(ctx); err != nil {
		return err
	}
	st := srv.Stats()
	fmt.Printf("final udp stats: rx_valid=%d tx_ok=%d drop_dup=%d replay_dup=%d\n",
		st.RxValid, st.TxOK, st.DropDup, st.ReplayDup)
	return nil
}

func cmdStub(args []string) error {
	fs := flag.NewFlagSet("stub", flag.ContinueOnError)
	iface := fs.String("iface", "", "peer interface to attach minimal XDP_PASS stub (required)")
	mode := fs.String("mode", "driver", "XDP attach mode: driver, generic, or auto")
	readyFile := fs.String("ready-file", "", "optional file touched once XDP stub is attached")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iface == "" {
		return fmt.Errorf("stub requires --iface")
	}

	runner, err := synbpf.AttachPassStub(*iface, *mode)
	if err != nil {
		return err
	}
	defer func() {
		if *readyFile != "" {
			_ = os.Remove(*readyFile)
		}
		_ = runner.Close()
	}()

	if *readyFile != "" {
		if err := os.WriteFile(*readyFile, []byte("ready\n"), 0o644); err != nil {
			return fmt.Errorf("write ready-file: %w", err)
		}
	}

	fmt.Printf("syn4ps3 XDP_PASS stub attached iface=%s mode=%s\n", *iface, *mode)
	sig := waitForSignal()
	fmt.Printf("received %s, detaching stub...\n", sig)
	return nil
}

func cmdSend(args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	addr := fs.String("addr", fmt.Sprintf("10.99.0.2:%d", wire.DefaultPort), "target IPv4 UDP address")
	inputStr := fs.String("input", "", "comma-separated 16 int8 payload values")
	samplesPath := fs.String("samples", "", "JSON file of labeled samples to classify and verify in batch")
	seq := fs.Uint("seq", 1, "starting sequence number")
	localPort := fs.Int("local-port", 0, "optional local UDP source port (0 = ephemeral)")
	timeout := fs.Duration("timeout", 200*time.Millisecond, "per-attempt receive timeout")
	retries := fs.Int("retries", 5, "maximum retransmission count")
	weightsPath := fs.String("weights", "", "optional model JSON to assert bit-exact parity against Go reference MLP")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inputStr == "" && *samplesPath == "" {
		return fmt.Errorf("send requires --input or --samples")
	}

	var refModel *nn.Model
	if *weightsPath != "" {
		m, err := nn.LoadJSON(*weightsPath)
		if err != nil {
			return err
		}
		refModel = &m
	}

	cl, err := client.DialLocalPort(*addr, *localPort, *timeout, *retries, uint32(*seq))
	if err != nil {
		return err
	}
	defer cl.Close()

	if *samplesPath != "" {
		samples, err := nn.LoadSamplesJSON(*samplesPath)
		if err != nil {
			return err
		}
		correct := 0
		for i, s := range samples {
			rep, err := cl.Send(s.Features)
			if err != nil {
				return fmt.Errorf("sample %d: %w", i, err)
			}
			if refModel != nil {
				want := refModel.Forward(s.Features)
				if rep.Output != want {
					return fmt.Errorf("sample %d inference mismatch: kernel=%v ref=%v", i, rep.Output, want)
				}
			}
			if nn.Argmax(rep.Output) == s.Label {
				correct++
			}
		}
		acc := 100.0 * float64(correct) / float64(len(samples))
		fmt.Printf("classified %d/%d samples correctly (%.1f%% accuracy, bit-exact parity verified=%v)\n",
			correct, len(samples), acc, refModel != nil)
		return nil
	}

	input, err := parseInt8Vec16(*inputStr)
	if err != nil {
		return err
	}

	reply, err := cl.SendSeq(uint32(*seq), input)
	if err != nil {
		return err
	}

	fmt.Printf("seq=%d ack=%d out=[%d,%d,%d,%d] pred=%s retries=%d rtt=%s\n",
		reply.Seq, reply.Ack,
		reply.Output[0], reply.Output[1], reply.Output[2], reply.Output[3],
		nn.ClassNames[nn.Argmax(reply.Output)],
		reply.Retries, reply.RTT.Round(time.Microsecond))

	if refModel != nil {
		want := refModel.Forward(input)
		if reply.Output != want {
			return fmt.Errorf("inference mismatch: kernel=%v reference=%v", reply.Output, want)
		}
		fmt.Printf("verified bit-exact match with reference MLP: [%d,%d,%d,%d]\n",
			want[0], want[1], want[2], want[3])
	}
	return nil
}

func cmdBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	addr := fs.String("addr", fmt.Sprintf("10.99.0.2:%d", wire.DefaultPort), "target IPv4 UDP address")
	count := fs.Int("count", 2000, "total timed requests")
	warmup := fs.Int("warmup", 100, "warmup requests")
	workers := fs.Int("workers", 1, "concurrent UDP client sockets")
	timeout := fs.Duration("timeout", 200*time.Millisecond, "per-attempt receive timeout")
	retries := fs.Int("retries", 3, "maximum retransmission count")
	inputStr := fs.String("input", "10,20,30,40,50,60,70,80,15,25,35,45,55,65,75,85", "comma-separated 16 int8 payload values")
	weightsPath := fs.String("weights", "", "optional model JSON to verify every reply")
	label := fs.String("label", "bench", "display label for benchmark output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	input, err := parseInt8Vec16(*inputStr)
	if err != nil {
		return err
	}
	var refModel *nn.Model
	if *weightsPath != "" {
		m, err := nn.LoadJSON(*weightsPath)
		if err != nil {
			return err
		}
		refModel = &m
	}

	res, err := bench.Run(bench.Config{
		Addr:       *addr,
		Count:      *count,
		Warmup:     *warmup,
		Workers:    *workers,
		Timeout:    *timeout,
		MaxRetries: *retries,
		Input:      input,
		RefModel:   refModel,
	})
	if err != nil {
		return err
	}

	fmt.Printf("%-18s count=%d workers=%d pps=%.0f p50=%s p95=%s p99=%s min=%s max=%s retries=%d\n",
		*label, res.Count, res.Workers, res.PPS,
		res.P50.Round(time.Microsecond),
		res.P95.Round(time.Microsecond),
		res.P99.Round(time.Microsecond),
		res.Min.Round(time.Microsecond),
		res.Max.Round(time.Microsecond),
		res.TotalRetry)
	return nil
}

func cmdTrain(args []string) error {
	fs := flag.NewFlagSet("train", flag.ContinueOnError)
	seed := fs.Int64("seed", 1337, "deterministic RNG seed")
	epochs := fs.Int("epochs", 250, "training epochs")
	outWeights := fs.String("out-weights", "testdata/weights_trained.json", "output quantized weights JSON path")
	outSamples := fs.String("out-samples", "testdata/samples_trained.json", "output labeled evaluation samples JSON path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	rep, err := nn.TrainAndQuantize(*seed, *epochs)
	if err != nil {
		return err
	}
	if err := rep.Model.SaveJSON(*outWeights); err != nil {
		return err
	}
	if err := nn.SaveSamplesJSON(*outSamples, rep.EvalSubset); err != nil {
		return err
	}

	fmt.Printf("trained 16->8->4 telemetry MLP (seed=%d epochs=%d train=%d test=%d)\n",
		*seed, *epochs, rep.TrainSamples, rep.TestSamples)
	fmt.Printf("accuracy: float=%.2f%% quantized_int8=%.2f%% (shift1=%d shift2=%d)\n",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2)
	fmt.Printf("wrote %s and %s (%d eval samples)\n", *outWeights, *outSamples, len(rep.EvalSubset))
	return nil
}

func cmdSwap(args []string) error {
	fs := flag.NewFlagSet("swap", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3", "bpffs pin directory")
	weightsPath := fs.String("weights", "", "path to new quantized MLP weights JSON (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *weightsPath == "" {
		return fmt.Errorf("swap requires --weights")
	}

	model, err := nn.LoadJSON(*weightsPath)
	if err != nil {
		return err
	}
	slot, err := synbpf.HotSwapPinned(*pinDir, model)
	if err != nil {
		return err
	}
	fmt.Printf("atomically hot-swapped weights from %s into %s (active_slot=%d)\n", *weightsPath, *pinDir, slot)
	return nil
}

func cmdStats(args []string) error {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3", "bpffs pin directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, peers, err := synbpf.ReadStatsPinned(*pinDir)
	if err != nil {
		return err
	}

	if *asJSON {
		out := struct {
			Stats synbpf.Stats                `json:"stats"`
			Peers map[string]synbpf.PeerState `json:"peers"`
		}{Stats: st, Peers: peers}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("rx_valid=%d tx_ok=%d drop_dup=%d replay_dup=%d chain_fwd=%d ring_emit=%d ring_drop=%d pass_other=%d err_map=%d active_slot=%d telemetry=%v\n",
		st.RxValid, st.TxOK, st.DropDup, st.ReplayDup, st.ChainFwd, st.RingEmit, st.RingDrop, st.PassOther, st.ErrMap, st.ActiveSlot, st.TelemetryEnabled)
	for ep, p := range peers {
		fmt.Printf("peer=%s last_seq=%d last_out=[%d,%d,%d,%d]\n",
			ep, p.LastSeq, p.LastOut[0], p.LastOut[1], p.LastOut[2], p.LastOut[3])
	}
	return nil
}

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3", "bpffs pin directory")
	count := fs.Int("count", 0, "stop after receiving N events (0 = stream until SIGINT/timeout)")
	timeout := fs.Duration("timeout", 0, "optional watch timeout (0 = none)")
	asJSON := fs.Bool("json", false, "output NDJSON events")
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
	err := synbpf.WatchEvents(ctx, *pinDir, func(ev synbpf.Event) bool {
		seen++
		if *asJSON {
			_ = enc.Encode(ev)
		} else {
			fmt.Printf("ts=%d if=%d src=%s:%d seq=%d action=%s slot=%d out=[%d,%d,%d,%d] pred=%s\n",
				ev.TimestampNS, ev.IngressIfindex, ev.SrcIP, ev.SrcPort, ev.Seq,
				ev.ActionName, ev.ActiveSlot,
				ev.Output[0], ev.Output[1], ev.Output[2], ev.Output[3], ev.PredName)
		}
		if *count > 0 && seen >= *count {
			return false
		}
		return true
	})
	if err != nil {
		return err
	}
	if *count > 0 && seen < *count {
		return fmt.Errorf("watch received %d/%d events before exit", seen, *count)
	}
	return nil
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	iface := fs.String("iface", "", "optional single interface to probe (default: all non-loopback)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	probes, err := synbpf.ProbeInterfaces(*iface)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(probes)
	}

	for _, p := range probes {
		fmt.Printf("iface=%-16s idx=%-3d driver=%-16s offload_mlp=%-5v (%s)\n",
			p.Name, p.Index, p.Driver, p.OffloadLoadOK, p.OffloadDetail)
		if p.OffloadLoadOK {
			fmt.Printf("  host_prog_offload=%v (%s)\n", p.HostProgOffloadOK, p.HostProgDetail)
		}
	}
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	repV1, err := synbpf.VerifyAll()
	if err != nil {
		return err
	}
	repV2, err := synbpf.VerifyV2All()
	if err != nil {
		return err
	}
	repPlug, err := synbpf.VerifyPluginsAll()
	if err != nil {
		return err
	}
	if *asJSON {
		out := struct {
			V1      synbpf.VerifyReport `json:"v1"`
			V2      synbpf.VerifyReport `json:"v2"`
			Plugins synbpf.VerifyReport `json:"plugins"`
		}{V1: repV1, V2: repV2, Plugins: repPlug}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	printRep := func(tag string, rep synbpf.VerifyReport) {
		fmt.Printf("[%s] CO-RE BTF: .BTF=%d bytes .BTF.ext=%d bytes\n", tag, rep.BTFBytes, rep.BTFExtBytes)
		for _, p := range rep.Programs {
			if p.VerifiedInKernel {
				fmt.Printf("  %-20s bytecode=%-4d float_ops=%d verified=true  processed=%-5d stack=%-3dB max_states=%d peak_states=%d\n",
					p.Name, p.BytecodeInsns, p.FloatOps, p.ProcessedInsns, p.StackDepthBytes, p.MaxStatesPerInsn, p.PeakStates)
			} else {
				fmt.Printf("  %-20s bytecode=%-4d float_ops=%d verified=static-only (run with sudo for kernel verifier proof)\n",
					p.Name, p.BytecodeInsns, p.FloatOps)
			}
		}
	}
	printRep("v1", repV1)
	printRep("v2", repV2)
	printRep("plugins", repPlug)
	return nil
}

func parseInt8Vec16(s string) ([wire.PayloadLen]int8, error) {
	var out [wire.PayloadLen]int8
	parts := strings.Split(s, ",")
	if len(parts) != wire.PayloadLen {
		return out, fmt.Errorf("expected %d comma-separated int8 values, got %d", wire.PayloadLen, len(parts))
	}
	for i, raw := range parts {
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 8)
		if err != nil {
			return out, fmt.Errorf("invalid int8 at index %d (%q): %w", i, raw, err)
		}
		out[i] = int8(v)
	}
	return out, nil
}
