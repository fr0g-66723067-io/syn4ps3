package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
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

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/mcp"
	"github.com/fr0g-66723067-io/syn4ps3/internal/metrics"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/swarm"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func cmdV2TrainSwarm(args []string) error {
	fs := flag.NewFlagSet("v2-train-swarm", flag.ContinueOnError)
	seed := fs.Int64("seed", 7777, "deterministic RNG seed")
	epochs := fs.Int("epochs", 200, "training epochs")
	outWeights := fs.String("out-weights", "testdata/v2_swarm_model.json", "output swarm latent-intent router model JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *epochs < 0 {
		return errUsage("--epochs must be >= 0")
	}

	rep, err := nn.TrainV2SwarmRouter(*seed, *epochs)
	if err != nil {
		return err
	}
	if err := rep.Model.SaveJSON(*outWeights); err != nil {
		return err
	}
	fmt.Printf("trained swarm 8-action latent-intent router (64->32->16->8, seed=%d epochs=%d)\n", *seed, *epochs)
	fmt.Printf("accuracy: float=%.2f%% quantized_int8=%.2f%% (shifts=%d,%d,%d)\n",
		rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3)
	fmt.Printf("wrote %s\n", *outWeights)
	return nil
}

func cmdSwarmNode(args []string) error {
	fs := flag.NewFlagSet("swarm-node", flag.ContinueOnError)
	nodeID := fs.String("id", "node-1", "unique worker node identifier")
	iface := fs.String("iface", "", "network interface to attach XDP v2 swarm router (required)")
	mode := fs.String("mode", "driver", "XDP attach mode: driver, generic, or auto")
	swarmModel := fs.String("swarm-model", "", "path to model_id=0 latent-intent router JSON (required)")
	inferModel := fs.String("infer-model", "", "optional path to model_id=1 secondary classifier JSON (for latent relay)")
	sandboxDir := fs.String("root", "", "strict sandbox root directory for FS operations (default: $XDG_STATE_HOME/syn4ps3/sandbox, mode 0700)")
	confThreshold := fs.Uint("conf-threshold", 60, "minimum Softmax confidence (0..255) to dispatch swarm actions")
	authFlags := bindAuthKeyFlags(fs)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_swarm", "bpffs pin directory")
	syncListen := fs.String("sync-listen", "", "optional UDP listen addr for binary SYNK KV/lock peer replication (e.g. 10.99.5.2:9997)")
	peersSpec := fs.String("peers", "", "optional comma-separated peer sync addresses: id=ip:port,...")
	fwdPeersSpec := fs.String("fwd-peers", "", "optional comma-separated XDP forward routes: slot=ip:port[@fallback_mac],... (uses Linux bpf_fib_lookup)")
	autoAdapt := fs.Bool("auto-adapt", false, "enable background plugin-telemetry-driven autonomous micro-updates")
	allowHostMetrics := fs.Bool("allow-host-metrics", false, "expose host hostname, PID, and RSS in sys_metrics responses")
	metricsListen := fs.String("metrics-listen", "", "optional Prometheus /metrics HTTP listen address (e.g. 127.0.0.1:9108)")
	sysPinDir := fs.String("sys-pin-dir", "/sys/fs/bpf/syn4ps3_sys", "pinned sys tracer map directory for distributed sys_model hot-swaps")
	sysModelPubkey := fs.String("sys-model-pubkey", "", "optional Ed25519 public key (path or hex) enforcing fail-closed SYNS verification on incoming sys_model blobs")
	sysModelPrivkey := fs.String("sys-model-privkey", "", "optional Ed25519 private key (path or hex) signing outgoing sys_model SYNS envelopes")
	sysMinEpoch := fs.Uint64("sys-min-epoch", 0, "minimum accepted SYNS v2 anti-rollback epoch for incoming sys_model envelopes")
	sysSignEpoch := fs.Uint64("sys-sign-epoch", 0, "epoch used to sign outgoing sys_model envelopes as SYNS v2 (0 = v1)")
	canaryWindow := fs.Duration("canary-window", 0, "post-swap LSM deny-delta canary window (0 disables automatic rollback)")
	canaryMaxDenySpike := fs.Uint64("canary-max-deny-spike", 5, "maximum tolerated LSMDeny increase during the canary window")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *canaryWindow < 0 {
		return errUsage("--canary-window must be >= 0")
	}
	if *iface == "" || *swarmModel == "" {
		return errUsage("swarm-node requires --iface and --swarm-model")
	}
	if *confThreshold > 255 {
		return errUsage("--conf-threshold %d out of range [0..255]", *confThreshold)
	}
	rootDir := strings.TrimSpace(*sandboxDir)
	if rootDir == "" {
		var err error
		rootDir, err = defaultSandboxDir()
		if err != nil {
			return err
		}
	}

	k0, k1, err := authFlags.resolve()
	if err != nil {
		return err
	}

	var sysModelPub ed25519.PublicKey
	if strings.TrimSpace(*sysModelPubkey) != "" {
		sysModelPub, err = nn.LoadEd25519PublicKey(*sysModelPubkey)
		if err != nil {
			return fmt.Errorf("load --sys-model-pubkey: %w", err)
		}
	}
	var sysModelPriv ed25519.PrivateKey
	if strings.TrimSpace(*sysModelPrivkey) != "" {
		sysModelPriv, err = nn.LoadEd25519PrivateKey(*sysModelPrivkey)
		if err != nil {
			return fmt.Errorf("load --sys-model-privkey: %w", err)
		}
	}

	m0, err := nn.LoadV2JSON(*swarmModel)
	if err != nil {
		return err
	}
	ctrl := synbpf.V2ModelCtrl{
		ConfThreshold: uint8(*confThreshold),
		EvalStride:    8,
		AuthK0:        k0,
		AuthK1:        k1,
	}
	models := map[uint8]nn.V2Model{0: m0}
	ctrls := map[uint8]synbpf.V2ModelCtrl{0: ctrl}

	if *inferModel != "" {
		m1, err := nn.LoadV2JSON(*inferModel)
		if err != nil {
			return err
		}
		models[1] = m1
		ctrls[1] = ctrl
	}

	runner, err := synbpf.LoadAndAttachV2(*iface, *mode, *pinDir, models, ctrls)
	if err != nil {
		return err
	}
	defer func() {
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	if strings.TrimSpace(*fwdPeersSpec) != "" {
		ifc, err := net.InterfaceByName(*iface)
		if err != nil {
			return fmt.Errorf("lookup iface %s for fwd-peers: %w", *iface, err)
		}
		for _, entry := range strings.Split(*fwdPeersSpec, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			// format: slot=ip:port (pure bpf_fib_lookup) or slot=ip:port@aa:bb:cc:dd:ee:ff (FIB + static fallback)
			eq := strings.IndexByte(entry, '=')
			if eq <= 0 {
				return fmt.Errorf("invalid --fwd-peers entry %q (want slot=ip:port[@mac])", entry)
			}
			slotN, err := strconv.ParseUint(entry[:eq], 10, 32)
			if err != nil {
				return fmt.Errorf("parse fwd peer slot in %q: %w", entry, err)
			}
			addrPart := entry[eq+1:]
			var dstMAC net.HardwareAddr
			if at := strings.IndexByte(addrPart, '@'); at > 0 {
				dstMAC, err = net.ParseMAC(addrPart[at+1:])
				if err != nil {
					return fmt.Errorf("parse fwd peer MAC in %q: %w", entry, err)
				}
				addrPart = addrPart[:at]
			}
			ua, err := net.ResolveUDPAddr("udp", addrPart)
			if err != nil {
				return fmt.Errorf("parse fwd peer addr in %q: %w", entry, err)
			}
			if err := runner.SetForwardPeer(uint32(slotN), ua.IP, uint16(ua.Port), dstMAC, ifc.HardwareAddr, true); err != nil {
				return fmt.Errorf("set forward peer slot %d: %w", slotN, err)
			}
		}
	}

	var peers []swarm.PeerSyncEndpoint
	if strings.TrimSpace(*peersSpec) != "" {
		parsed, err := parseNodeSpecs(*peersSpec)
		if err != nil {
			return err
		}
		for _, p := range parsed {
			peers = append(peers, swarm.PeerSyncEndpoint{ID: p.Name, Addr: p.Addr})
		}
	}

	worker, err := swarm.NewWorkerWithConfig(swarm.WorkerConfig{
		NodeID:       *nodeID,
		RootDir:      rootDir,
		Runner:       runner,
		K0:           k0,
		K1:           k1,
		SyncListen:   *syncListen,
		Peers:        peers,
		AutoAdapt:    *autoAdapt,
		SysPinDir:    *sysPinDir,
		SysHotSwapFn: synbpf.HotSwapSysPinned,
		SysReadStatsFn: func(pinDir string) (swarm.SysCanaryStats, error) {
			st, err := synbpf.ReadSysStatsPinned(pinDir)
			return swarm.SysCanaryStats{LSMDeny: st.LSMDeny}, err
		},
		SysModelPubKey:        sysModelPub,
		SysModelPrivKey:       sysModelPriv,
		SysModelMinEpoch:      *sysMinEpoch,
		SysModelSignEpoch:     *sysSignEpoch,
		SysCanaryWindow:       *canaryWindow,
		SysCanaryMaxDenySpike: *canaryMaxDenySpike,
	})
	if err != nil {
		return err
	}
	worker.SetHostMetricsEnabled(*allowHostMetrics)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if *metricsListen != "" {
		msrv, err := metrics.Start(ctx, *metricsListen, func() (metrics.Snapshot, error) {
			st, err := runner.Stats()
			if err != nil {
				return metrics.Snapshot{}, err
			}
			plugs, _, _ := runner.PluginTelemetry(0)
			return metrics.Snapshot{Node: *nodeID, Mode: "swarm-" + *mode, V2: st, Plugins: plugs}, nil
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
			} else {
				if rerr := runner.RotateAuthKey(nk0, nk1, true); rerr != nil {
					fmt.Fprintf(os.Stderr, "SIGHUP XDP auth-key rotate failed: %v\n", rerr)
				}
				if rerr := worker.RotateAuthKey(nk0, nk1, true); rerr != nil {
					fmt.Fprintf(os.Stderr, "SIGHUP worker/mesh auth-key rotate failed: %v\n", rerr)
				} else {
					fmt.Println("SIGHUP: rotated SipHash-2-4 auth key across XDP, worker, and SYNK mesh (previous key retained in grace slot)")
				}
			}
		}
		if *swarmModel != "" {
			if m, merr := nn.LoadV2JSON(*swarmModel); merr == nil {
				if slot, serr := runner.HotSwapModel(0, m); serr == nil {
					fmt.Printf("SIGHUP: hot-swapped swarm-model (model0) -> active_slot=%d\n", slot)
				}
			}
		}
		if *inferModel != "" {
			if m, merr := nn.LoadV2JSON(*inferModel); merr == nil {
				if slot, serr := runner.HotSwapModel(1, m); serr == nil {
					fmt.Printf("SIGHUP: hot-swapped infer-model (model1) -> active_slot=%d\n", slot)
				}
			}
		}
	})

	fmt.Printf("syn4ps3 swarm-node ready id=%s iface=%s mode=%s root=%s conf_th=%d sync=%s peers=%d auto_adapt=%v pin_dir=%s\n",
		*nodeID, *iface, *mode, rootDir, *confThreshold, *syncListen, len(peers), *autoAdapt, *pinDir)

	if err := worker.Run(ctx); err != nil {
		return err
	}
	if st, err := runner.Stats(); err == nil {
		fmt.Printf("swarm-node %s shutdown: rx=%d tx=%d swarm_disp=%d swarm_rej=%d auth_fail=%d err=%d\n",
			*nodeID, st.RxValid, st.TxOK, st.SwarmDispatch, st.SwarmReject, st.AuthFail, st.Err)
	}
	return nil
}

func parseNodeSpecs(spec string) ([]swarm.NodeEndpoint, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, errUsage("--nodes is required (e.g. n1=10.99.5.2:9998,n2=10.99.5.3:9998)")
	}
	var nodes []swarm.NodeEndpoint
	for i, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name := fmt.Sprintf("node-%d", i+1)
		addr := part
		if eq := strings.IndexByte(part, '='); eq > 0 {
			name = strings.TrimSpace(part[:eq])
			addr = strings.TrimSpace(part[eq+1:])
		}
		nodes = append(nodes, swarm.NodeEndpoint{Name: name, Addr: addr})
	}
	if len(nodes) == 0 {
		return nil, errUsage("--nodes must specify at least one valid node endpoint")
	}
	return nodes, nil
}

func cmdMCPServe(args []string) error {
	fs := flag.NewFlagSet("mcp-serve", flag.ContinueOnError)
	nodesSpec := fs.String("nodes", "", "comma-separated swarm nodes: name=ip:port,... (required)")
	authFlags := bindAuthKeyFlags(fs)
	timeout := fs.Duration("timeout", 500*time.Millisecond, "per-node RPC timeout")
	retries := fs.Int("retries", 2, "per-node UDP retries")
	allowMutations := fs.Bool("allow-mutations", false, "allow mutating MCP tools/ops (default: false, read-only)")
	toolsAllow := fs.String("tools", "", "optional comma-separated explicit MCP tool allowlist")
	requireInit := fs.Bool("require-init", false, "require MCP initialize handshake before tools/list or tools/call")
	auditLog := fs.Bool("audit-log", true, "emit structured JSON audit records for MCP tool calls to stderr")
	sysPinDir := fs.String("sys-pin-dir", "/sys/fs/bpf/syn4ps3_sys", "pinned sys tracer map directory exposed to sys_* MCP tools")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *timeout <= 0 {
		return errUsage("--timeout must be > 0")
	}
	if *retries < 0 {
		return errUsage("--retries must be >= 0")
	}
	nodes, err := parseNodeSpecs(*nodesSpec)
	if err != nil {
		return err
	}
	k0, k1, err := authFlags.resolve()
	if err != nil {
		return err
	}
	coord, err := swarm.NewCoordinator(nodes, k0, k1, *timeout, *retries)
	if err != nil {
		return err
	}
	defer coord.Close()

	var allowedTools []string
	if strings.TrimSpace(*toolsAllow) != "" {
		for _, t := range strings.Split(*toolsAllow, ",") {
			if t = strings.TrimSpace(t); t != "" {
				allowedTools = append(allowedTools, t)
			}
		}
	}
	var auditSink io.Writer = os.Stderr
	if !*auditLog {
		auditSink = io.Discard
	}
	ver, _ := buildVersionInfo()
	srv := mcp.NewServerWithOptions(coord, mcp.ServerOptions{
		Version:        ver,
		AllowMutations: *allowMutations,
		AllowedTools:   allowedTools,
		AuditLog:       auditSink,
		RequireInit:    *requireInit,
		SysPinDir:      *sysPinDir,
	})
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return srv.ServeStdioContext(ctx, os.Stdin, os.Stdout)
}

func cmdSwarmExec(args []string) error {
	fs := flag.NewFlagSet("swarm-exec", flag.ContinueOnError)
	nodesSpec := fs.String("nodes", "", "comma-separated swarm nodes: name=ip:port,... (required)")
	action := fs.String("action", "sys_metrics", "swarm action name (noop_heartbeat, fs_stat, fs_write, fs_read, fs_list, sys_metrics, net_policy, kv_state)")
	key := fs.String("key", "", "binary operand key/path")
	val := fs.String("value", "", "binary operand value/content")
	subop := fs.Uint("subop", 0, "sub-operation byte (e.g. kv_state: 0=get, 1=put)")
	authFlags := bindAuthKeyFlags(fs)
	timeout := fs.Duration("timeout", 500*time.Millisecond, "per-node timeout")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *subop > 255 {
		return errUsage("--subop %d out of range [0..255]", *subop)
	}
	if *timeout <= 0 {
		return errUsage("--timeout must be > 0")
	}
	nodes, err := parseNodeSpecs(*nodesSpec)
	if err != nil {
		return err
	}
	k0, k1, err := authFlags.resolve()
	if err != nil {
		return err
	}
	act, err := nn.ParseSwarmAction(*action)
	if err != nil {
		return errUsage("%v", err)
	}
	var operand []byte
	if *key != "" || *val != "" {
		operand, err = wire.EncodeBinaryOperand([]byte(*key), []byte(*val))
		if err != nil {
			return err
		}
	}
	coord, err := swarm.NewCoordinator(nodes, k0, k1, *timeout, 2)
	if err != nil {
		return err
	}
	defer coord.Close()

	reps, err := coord.DispatchLatent(nil, 0, uint8(*subop), nn.EncodeLatentIntent(act, 0, 0), operand)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(reps)
}
