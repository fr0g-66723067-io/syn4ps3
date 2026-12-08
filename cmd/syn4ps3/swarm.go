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

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/mcp"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/swarm"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func cmdV2TrainSwarm(args []string) error {
	fs := flag.NewFlagSet("v2-train-swarm", flag.ContinueOnError)
	seed := fs.Int64("seed", 7777, "deterministic RNG seed")
	epochs := fs.Int("epochs", 200, "training epochs")
	outWeights := fs.String("out-weights", "testdata/v2_swarm_model.json", "output swarm latent-intent router model JSON")
	if err := fs.Parse(args); err != nil {
		return err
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
	sandboxDir := fs.String("root", "/tmp/syn4ps3-sandbox", "strict sandbox root directory for FS operations")
	confThreshold := fs.Uint("conf-threshold", 60, "minimum Softmax confidence (0..255) to dispatch swarm actions")
	authKeyHex := fs.String("auth-key", wire.DefaultSipHashKeyHex, "32-hex-char 128-bit SipHash-2-4 secret key")
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3_swarm", "bpffs pin directory")
	syncListen := fs.String("sync-listen", "", "optional UDP listen addr for binary SYNK KV/lock peer replication (e.g. 10.99.5.2:9997)")
	peersSpec := fs.String("peers", "", "optional comma-separated peer sync addresses: id=ip:port,...")
	fwdPeersSpec := fs.String("fwd-peers", "", "optional comma-separated XDP forward routes: slot=ip:port[@fallback_mac],... (uses Linux bpf_fib_lookup)")
	autoAdapt := fs.Bool("auto-adapt", false, "enable background plugin-telemetry-driven autonomous micro-updates")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iface == "" || *swarmModel == "" {
		return fmt.Errorf("swarm-node requires --iface and --swarm-model")
	}

	k0, k1, err := wire.ParseHexKey128(*authKeyHex)
	if err != nil {
		return err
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
	defer runner.Close()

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
			ua, err := net.ResolveUDPAddr("udp4", addrPart)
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

	worker, err := swarm.NewWorkerWithMesh(*nodeID, *sandboxDir, runner, k0, k1, *syncListen, peers, *autoAdapt)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	fmt.Printf("syn4ps3 swarm-node ready id=%s iface=%s mode=%s root=%s conf_th=%d sync=%s peers=%d auto_adapt=%v pin_dir=%s\n",
		*nodeID, *iface, *mode, *sandboxDir, *confThreshold, *syncListen, len(peers), *autoAdapt, *pinDir)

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
		return nil, fmt.Errorf("--nodes is required (e.g. n1=10.99.5.2:9998,n2=10.99.5.3:9998)")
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
	return nodes, nil
}

func cmdMCPServe(args []string) error {
	fs := flag.NewFlagSet("mcp-serve", flag.ContinueOnError)
	nodesSpec := fs.String("nodes", "", "comma-separated swarm nodes: name=ip:port,... (required)")
	authKeyHex := fs.String("auth-key", wire.DefaultSipHashKeyHex, "32-hex-char 128-bit SipHash-2-4 secret key")
	timeout := fs.Duration("timeout", 500*time.Millisecond, "per-node RPC timeout")
	retries := fs.Int("retries", 2, "per-node UDP retries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	nodes, err := parseNodeSpecs(*nodesSpec)
	if err != nil {
		return err
	}
	k0, k1, err := wire.ParseHexKey128(*authKeyHex)
	if err != nil {
		return err
	}
	coord, err := swarm.NewCoordinator(nodes, k0, k1, *timeout, *retries)
	if err != nil {
		return err
	}
	defer coord.Close()

	srv := mcp.NewServer(coord)
	return srv.ServeStdio(os.Stdin, os.Stdout)
}

func cmdSwarmExec(args []string) error {
	fs := flag.NewFlagSet("swarm-exec", flag.ContinueOnError)
	nodesSpec := fs.String("nodes", "", "comma-separated swarm nodes: name=ip:port,... (required)")
	action := fs.String("action", "sys_metrics", "swarm action name (noop_heartbeat, fs_stat, fs_write, fs_read, fs_list, sys_metrics, net_policy, kv_state)")
	key := fs.String("key", "", "binary operand key/path")
	val := fs.String("value", "", "binary operand value/content")
	subop := fs.Uint("subop", 0, "sub-operation byte (e.g. kv_state: 0=get, 1=put)")
	authKeyHex := fs.String("auth-key", wire.DefaultSipHashKeyHex, "32-hex-char 128-bit SipHash-2-4 secret key")
	timeout := fs.Duration("timeout", 500*time.Millisecond, "per-node timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	nodes, err := parseNodeSpecs(*nodesSpec)
	if err != nil {
		return err
	}
	k0, k1, err := wire.ParseHexKey128(*authKeyHex)
	if err != nil {
		return err
	}
	act, err := nn.ParseSwarmAction(*action)
	if err != nil {
		return err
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
