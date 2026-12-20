package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 2
	}

	var err error
	switch args[0] {
	case "-h", "--help", "help":
		usage(os.Stdout)
		return 0
	case "version", "-v", "--version":
		err = cmdVersion(args[1:])
	case "serve":
		err = cmdServe(args[1:], false)
	case "serve-stage1":
		err = cmdServeStage1(args[1:])
	case "serve-stage2":
		err = cmdServe(args[1:], true)
	case "serve-udp":
		err = cmdServeUDP(args[1:])
	case "stub":
		err = cmdStub(args[1:])
	case "send":
		err = cmdSend(args[1:])
	case "bench":
		err = cmdBench(args[1:])
	case "train":
		err = cmdTrain(args[1:])
	case "quantize":
		err = cmdQuantize(args[1:])
	case "swap":
		err = cmdSwap(args[1:])
	case "stats":
		err = cmdStats(args[1:])
	case "watch":
		err = cmdWatch(args[1:])
	case "probe":
		err = cmdProbe(args[1:])
	case "verify":
		err = cmdVerify(args[1:])
	case "keygen":
		err = cmdKeygen(args[1:])
	case "v2-train":
		err = cmdV2Train(args[1:])
	case "v2-train-flow":
		err = cmdV2TrainFlow(args[1:])
	case "v2-train-ai-attacker":
		err = cmdV2TrainAIAttacker(args[1:])
	case "v2-train-swarm":
		err = cmdV2TrainSwarm(args[1:])
	case "v2-extract-pcap":
		err = cmdV2ExtractPcap(args[1:])
	case "v2-quantize":
		err = cmdV2Quantize(args[1:])
	case "v2-serve":
		err = cmdV2Serve(args[1:])
	case "v2-serve-udp":
		err = cmdV2ServeUDP(args[1:])
	case "v2-send":
		err = cmdV2Send(args[1:])
	case "v2-swap":
		err = cmdV2Swap(args[1:])
	case "v2-rotate-key":
		err = cmdV2RotateKey(args[1:])
	case "v2-allowlist":
		err = cmdV2Allowlist(args[1:])
	case "v2-stats":
		err = cmdV2Stats(args[1:])
	case "v2-flows":
		err = cmdV2Flows(args[1:])
	case "v2-watch":
		err = cmdV2Watch(args[1:])
	case "v2-adapt":
		err = cmdV2Adapt(args[1:])
	case "v2-bench":
		err = cmdV2Bench(args[1:])
	case "sys-train":
		err = cmdSysTrain(args[1:])
	case "sys-serve":
		err = cmdSysServe(args[1:])
	case "sys-record":
		err = cmdSysRecord(args[1:])
	case "sys-watch":
		err = cmdSysWatch(args[1:])
	case "sys-procs":
		err = cmdSysProcs(args[1:])
	case "sys-stats":
		err = cmdSysStats(args[1:])
	case "sys-swap":
		err = cmdSysSwap(args[1:])
	case "sys-policy":
		err = cmdSysPolicy(args[1:])
	case "sys-allowlist":
		err = cmdSysAllowlist(args[1:])
	case "sys-quarantine":
		err = cmdSysQuarantine(args[1:])
	case "sys-keygen":
		err = cmdSysKeygen(args[1:])
	case "sys-sign":
		err = cmdSysSign(args[1:])
	case "sys-verify-sig":
		err = cmdSysVerifySig(args[1:])
	case "sys-cg-policy":
		err = cmdSysCgPolicy(args[1:])
	case "swarm-node":
		err = cmdSwarmNode(args[1:])
	case "swarm-exec":
		err = cmdSwarmExec(args[1:])
	case "mcp-serve":
		err = cmdMCPServe(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", args[0])
		usage(os.Stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(os.Stderr, "usage error: %v\n", err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `usage: syn4ps3 <command> [flags]

v1 XDP Data Plane (16->8->4 int8 MLP):
  train          Train and quantize a v1 4-class MLP (built-in or --dataset CSV/JSON/JSONL)
  quantize       Quantize external float64 v1 weights JSON into XDP int8/int32 format
  serve          Attach standalone v1 XDP MLP (or hardware offload)
  serve-stage1   Attach Node A chained Layer-1 XDP forwarder
  serve-stage2   Attach Node B chained Layer-2 XDP responder
  serve-udp      Run unprivileged userspace UDP baseline server
  stub           Attach minimal XDP_PASS peer stub for veth driver mode
  send           Send v1 inference requests or evaluate a sample set
  bench          Benchmark v1 UDP/XDP inference throughput and latency
  swap           Atomically hot-swap pinned v1 weights
  stats          Read pinned v1 per-CPU counters and dedup state
  watch          Stream pinned v1 ringbuf telemetry events

v2 Tail-Call ML Engine (64->32->16->8 residual GELU MLP):
  v2-train             Train and quantize a v2 8-class MLP (--data-type network|ai_attacker, built-in, PCAP, or --dataset)
  v2-train-flow        Train a flow-calibrated v2 model for inline L3/L4 defense
  v2-train-ai-attacker Train a defensive ai_attacker XDP blocking model from PCAP/PCAPNG, CSV/JSONL, or synthetic flows
  v2-train-swarm       Train an 8-action latent-intent swarm router model
  v2-extract-pcap Extract 64-D v2 flow features from a .pcap capture into CSV/JSONL/JSON
  v2-quantize    Quantize external float64 v2 weights JSON (e.g. PyTorch/NumPy) for XDP
  v2-serve       Attach the 4-stage tail-called v2 XDP engine
  v2-serve-udp   Run unprivileged cross-OS userspace v2 ("SYN5") UDP server
  v2-send        Send v2 infer/batch/policy/flow/control opcodes
  v2-swap        Atomically hot-swap a pinned v2 model slot (0..7)
  v2-rotate-key  Rotate the pinned SipHash-2-4 auth key with zero-downtime grace window
  v2-allowlist   Manage live IPv4/IPv6 CIDR allowlist bypassing inline ML drop (add|del|list)
  v2-stats       Read pinned v2 per-CPU counters
  v2-flows       Inspect live kernel v2 flow table and verdicts
  v2-watch       Stream pinned v2 ringbuf telemetry events
  v2-adapt       Run closed-loop ringbuf -> SipHash weight-delta controller
  v2-bench       Benchmark v2 single/batched inference throughput

sys Host/Kernel-Event Engine (64->32->16->8 CO-RE tracepoint/fentry/LSM):
  sys-train      Train and quantize the sys host-event model (synthetic or --dataset)
  sys-serve      Attach system-wide sys behavioral tracer/enforcer with metrics
  sys-record     Record live sys feature samples to CSV/JSONL for retraining
  sys-watch      Stream pinned sys ringbuf telemetry events
  sys-procs      List tracked sys processes sorted by event count
  sys-stats      Read pinned sys per-CPU counters and runtime state
  sys-swap       Atomically hot-swap a pinned sys model slot (0..3)
  sys-policy     Update pinned sys enforcement policy live (e.g. --enforce audit)
  sys-allowlist  Manage sys PID/cgroup/comm allowlists (add|del|list)
  sys-quarantine List/enforce bidirectional sys<->XDP peer quarantine (--list|--add|--remove)
  sys-keygen     Generate an Ed25519 keypair for signed sys_model SYNS envelopes
  sys-sign       Sign a sys model (2,928-byte raw payload) into a SYNS envelope
  sys-verify-sig Verify a SYNS signed sys model envelope and print its SHA-256
  sys-cg-policy  Manage per-cgroup multi-model sys policies (list|set|remove, --load-model)

Swarm & MCP:
  swarm-node     Run an XDP-backed sandboxed swarm worker + KVMesh node
  swarm-exec     Dispatch a latent-intent swarm action via CLI
  mcp-serve      Serve MCP JSON-RPC 2.0 over stdio (read-only by default)

Audit & Diagnostics:
  keygen         Generate a 128-bit SipHash-2-4 secret key (mode 0600 file or stdout)
  verify         Audit embedded CO-RE BTF ELFs (and kernel verifier if privileged)
  probe          Probe Linux NICs for XDP hardware offload support
  version        Print build version and platform metadata

Run "syn4ps3 <command> -h" for command-specific flags.`)
}

func waitForSignal() os.Signal {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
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
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *iface == "" || *weightsPath == "" {
		return errUsage("%s requires --iface and --weights", name)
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
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *inIface == "" || *outIface == "" || *weightsPath == "" ||
		*localInIP == "" || *localOutIP == "" || *nextIP == "" ||
		*nextMAC == "" || *clientMAC == "" {
		return errUsage("serve-stage1 requires --in-iface, --out-iface, --weights, --local-in-ip, --local-out-ip, --next-ip, --next-mac, --client-mac")
	}

	model, err := nn.LoadJSON(*weightsPath)
	if err != nil {
		return err
	}
	lInIP, err := parseIPv4Flag("--local-in-ip", *localInIP)
	if err != nil {
		return err
	}
	lOutIP, err := parseIPv4Flag("--local-out-ip", *localOutIP)
	if err != nil {
		return err
	}
	nIP, err := parseIPv4Flag("--next-ip", *nextIP)
	if err != nil {
		return err
	}
	nMAC, err := net.ParseMAC(*nextMAC)
	if err != nil {
		return errUsage("parse --next-mac: %v", err)
	}
	cMAC, err := net.ParseMAC(*clientMAC)
	if err != nil {
		return errUsage("parse --client-mac: %v", err)
	}

	cfg := synbpf.ChainConfig{
		InIface:    *inIface,
		OutIface:   *outIface,
		LocalInIP:  lInIP,
		LocalOutIP: lOutIP,
		NextIP:     nIP,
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
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *weightsPath == "" {
		return errUsage("serve-udp requires --weights")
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
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *iface == "" {
		return errUsage("stub requires --iface")
	}

	runner, err := synbpf.AttachPassStub(*iface, *mode)
	if err != nil {
		return err
	}
	defer func() {
		if *readyFile != "" {
			_ = os.Remove(*readyFile)
		}
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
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
	floatInputStr := fs.String("float-input", "", "comma-separated 16 float64 feature values (transformed via --scaler)")
	scalerPath := fs.String("scaler", "", "feature Scaler JSON path (required with --float-input)")
	samplesPath := fs.String("samples", "", "JSON file of labeled samples to classify and verify in batch")
	seq := fs.Uint("seq", 1, "starting sequence number")
	localPort := fs.Int("local-port", 0, "optional local UDP source port (0 = ephemeral)")
	timeout := fs.Duration("timeout", 200*time.Millisecond, "per-attempt receive timeout")
	retries := fs.Int("retries", 5, "maximum retransmission count")
	weightsPath := fs.String("weights", "", "optional model JSON to assert bit-exact parity against Go reference MLP")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *inputStr == "" && *floatInputStr == "" && *samplesPath == "" {
		return errUsage("send requires --input, --float-input, or --samples")
	}
	if *floatInputStr != "" && *scalerPath == "" {
		return errUsage("--float-input requires --scaler")
	}
	if *scalerPath != "" && *floatInputStr == "" {
		return errUsage("--scaler requires --float-input")
	}
	if *localPort < 0 || *localPort > 65535 {
		return errUsage("--local-port %d out of range [0..65535]", *localPort)
	}
	if *timeout <= 0 {
		return errUsage("--timeout must be > 0")
	}
	if *retries < 0 {
		return errUsage("--retries must be >= 0")
	}

	var refModel *nn.Model
	if *weightsPath != "" {
		m, err := nn.LoadJSON(*weightsPath)
		if err != nil {
			return err
		}
		refModel = &m
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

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
		if len(samples) == 0 {
			return fmt.Errorf("samples file %q contains 0 samples", *samplesPath)
		}
		correct := 0
		for i, s := range samples {
			rep, err := cl.SendContext(ctx, s.Features)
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

	var input [wire.PayloadLen]int8
	if *floatInputStr != "" {
		vals, err := parseFloat64Vec(*floatInputStr, wire.PayloadLen)
		if err != nil {
			return errUsage("%v", err)
		}
		sc, err := nn.LoadScalerJSON(*scalerPath)
		if err != nil {
			return err
		}
		input, err = sc.TransformV1(vals)
		if err != nil {
			return err
		}
	} else {
		var err error
		input, err = parseInt8Vec16(*inputStr)
		if err != nil {
			return errUsage("%v", err)
		}
	}

	reply, err := cl.SendSeqContext(ctx, uint32(*seq), input)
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
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *count <= 0 {
		return errUsage("--count must be > 0")
	}
	if *warmup < 0 {
		return errUsage("--warmup must be >= 0")
	}
	if *workers <= 0 || *workers > bench.MaxWorkers {
		return errUsage("--workers must be in [1..%d]", bench.MaxWorkers)
	}
	if *timeout <= 0 {
		return errUsage("--timeout must be > 0")
	}
	if *retries < 0 {
		return errUsage("--retries must be >= 0")
	}

	input, err := parseInt8Vec16(*inputStr)
	if err != nil {
		return errUsage("%v", err)
	}
	var refModel *nn.Model
	if *weightsPath != "" {
		m, err := nn.LoadJSON(*weightsPath)
		if err != nil {
			return err
		}
		refModel = &m
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	res, err := bench.RunContext(ctx, bench.Config{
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
	datasetPath := fs.String("dataset", "", "optional BYO labeled dataset (JSON, JSONL, or CSV, 16 features)")
	format := fs.String("format", nn.DatasetFormatAuto, "dataset format: auto, json, jsonl, or csv")
	scale := fs.String("scale", nn.ScaleAuto, "feature scaling mode: auto, none, maxabs, minmax, or zscore")
	labelsSpec := fs.String("labels", "", "optional comma-separated class names for string labels")
	splitRatio := fs.Float64("split", 0.8, "stratified train split ratio in (0, 1] when --dataset is set")
	maxDatasetBytes := fs.Int64("max-dataset-bytes", nn.MaxDatasetBytes, "maximum dataset file size in bytes (0 = unlimited)")
	outWeights := fs.String("out-weights", "testdata/weights_trained.json", "output quantized weights JSON path")
	outSamples := fs.String("out-samples", "testdata/samples_trained.json", "output labeled evaluation samples JSON path")
	outScaler := fs.String("out-scaler", "", "optional output path for fitted feature Scaler JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *epochs < 0 {
		return errUsage("--epochs must be >= 0")
	}
	if *outScaler != "" && *datasetPath == "" {
		return errUsage("--out-scaler requires --dataset")
	}
	maxBytes, err := resolveMaxDatasetBytes(*maxDatasetBytes)
	if err != nil {
		return err
	}

	var (
		rep nn.TrainReport
		sc  *nn.Scaler
	)
	if *datasetPath != "" {
		samples, fitted, lErr := nn.LoadV1Dataset(*datasetPath, nn.DatasetOptions{
			Format:   *format,
			Scale:    *scale,
			Labels:   parseLabelList(*labelsSpec),
			MaxBytes: maxBytes,
		})
		if lErr != nil {
			return lErr
		}
		sc = &fitted
		trainSet, testSet, sErr := nn.SplitV1Dataset(samples, *splitRatio, *seed)
		if sErr != nil {
			return errUsage("%v", sErr)
		}
		rep, err = nn.TrainOnDataset(*seed, *epochs, trainSet, testSet)
	} else {
		rep, err = nn.TrainAndQuantize(*seed, *epochs)
	}
	if err != nil {
		return err
	}
	if err := rep.Model.SaveJSON(*outWeights); err != nil {
		return err
	}
	if *outSamples != "" {
		if err := nn.SaveSamplesJSON(*outSamples, rep.EvalSubset); err != nil {
			return err
		}
	}
	if *outScaler != "" && sc != nil {
		if err := sc.SaveJSON(*outScaler); err != nil {
			return err
		}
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
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *weightsPath == "" {
		return errUsage("swap requires --weights")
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
	if err := parseFlags(fs, args); err != nil {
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
	if err := parseFlags(fs, args); err != nil {
		return err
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
	err := synbpf.WatchEvents(ctx, *pinDir, func(ev synbpf.Event) bool {
		seen++
		if *asJSON {
			if err := enc.Encode(ev); err != nil {
				writeErr = err
				return false
			}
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
	if writeErr != nil {
		return fmt.Errorf("encode watch event: %w", writeErr)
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
	if err := parseFlags(fs, args); err != nil {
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
	if err := parseFlags(fs, args); err != nil {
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
	repSys, err := synbpf.VerifySysAll()
	if err != nil {
		return err
	}
	if *asJSON {
		out := struct {
			V1      synbpf.VerifyReport `json:"v1"`
			V2      synbpf.VerifyReport `json:"v2"`
			Plugins synbpf.VerifyReport `json:"plugins"`
			Sys     synbpf.VerifyReport `json:"sys"`
		}{V1: repV1, V2: repV2, Plugins: repPlug, Sys: repSys}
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
			} else if p.VerifierStatsLine != "" {
				fmt.Printf("  %-20s bytecode=%-4d float_ops=%d verified=skipped (%s)\n",
					p.Name, p.BytecodeInsns, p.FloatOps, p.VerifierStatsLine)
			} else {
				fmt.Printf("  %-20s bytecode=%-4d float_ops=%d verified=static-only (run with sudo for kernel verifier proof)\n",
					p.Name, p.BytecodeInsns, p.FloatOps)
			}
		}
	}
	printRep("v1", repV1)
	printRep("v2", repV2)
	printRep("plugins", repPlug)
	printRep("sys", repSys)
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

func parseFloat64Vec(s string, dim int) ([]float64, error) {
	parts := strings.Split(s, ",")
	if len(parts) != dim {
		return nil, fmt.Errorf("expected %d comma-separated float values, got %d", dim, len(parts))
	}
	out := make([]float64, dim)
	for i, raw := range parts {
		v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil {
			return nil, fmt.Errorf("invalid float at index %d (%q): %w", i, raw, err)
		}
		out[i] = v
	}
	return out, nil
}
