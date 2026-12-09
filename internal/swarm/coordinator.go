package swarm

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// NodeEndpoint identifies one XDP-enabled swarm worker node.
type NodeEndpoint struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	ip   string
}

// ReturnAuthStats tracks end-to-end cryptographic return-path authentication counters.
type ReturnAuthStats struct {
	XDPVerified          uint64 `json:"xdp_ack_verified"`
	XDPRejected          uint64 `json:"xdp_ack_rejected"`
	ResultVerified       uint64 `json:"result_verified"`
	ResultAuthRejected   uint64 `json:"result_auth_rejected"`
	ResultReplayRejected uint64 `json:"result_replay_rejected"`
}

// NodePingReport summarizes one node's XDP_TX ping reply.
type NodePingReport struct {
	Node       string `json:"node"`
	Addr       string `json:"addr"`
	OK         bool   `json:"ok"`
	RTTUS      int64  `json:"rtt_us"`
	ActiveSlot uint8  `json:"active_slot"`
	KernelNS   uint64 `json:"kernel_ns"`
	Error      string `json:"error,omitempty"`
}

// NodeActionReport captures both the kernel XDP neural-routing ACK and the
// sandboxed actuator's binary execution result for one node.
type NodeActionReport struct {
	Node            string  `json:"node"`
	Addr            string  `json:"addr"`
	TaskSeq         uint32  `json:"task_seq"`
	XDPDecodedClass uint8   `json:"xdp_decoded_class"`
	XDPActionName   string  `json:"xdp_action_name"`
	XDPConfidence   uint8   `json:"xdp_confidence"`
	XDPDispatched   bool    `json:"xdp_dispatched"`
	XDPRejectedConf bool    `json:"xdp_rejected_low_conf"`
	XDPConfThresh   uint8   `json:"xdp_conf_threshold"`
	XDPACKVerified  bool    `json:"xdp_ack_verified"`
	XDPRTTUS        int64   `json:"xdp_rtt_us"`
	ActuatorStatus  uint8   `json:"actuator_status"`
	ActuatorExecUS  uint32  `json:"actuator_exec_us"`
	TotalRTTUS      int64   `json:"total_rtt_us"`
	StateVec        []int   `json:"state_vec,omitempty"`
	DataHex         string  `json:"data_hex,omitempty"`
	DataUTF8        string  `json:"data_utf8,omitempty"`
	Error           string  `json:"error,omitempty"`
}

// LatentRelayReport captures a zero-human-language model-to-model relay where
// SourceNode's quantized int8[64] state vector is fed straight into TargetNode's XDP MLP.
type LatentRelayReport struct {
	SourceNode   string  `json:"source_node"`
	SourceAction string  `json:"source_action"`
	TargetNode   string  `json:"target_node"`
	TargetModel  uint8   `json:"target_model"`
	TargetPred   uint8   `json:"target_pred"`
	TargetClass  string  `json:"target_class"`
	TargetConf   uint8   `json:"target_conf"`
	TargetLogits [8]int8 `json:"target_logits"`
	RelayRTTUS   int64   `json:"relay_rtt_us"`
	LatentVec    []int   `json:"latent_vec"`
}

// NodeLockReport summarizes a distributed quorum lock operation on one node.
type NodeLockReport struct {
	Node        string `json:"node"`
	LockName    string `json:"lock_name"`
	Op          string `json:"op"`
	Acquired    bool   `json:"acquired"`
	Held        bool   `json:"held"`
	Holder      string `json:"holder"`
	Token       uint64 `json:"token"`
	RemainingMS uint32 `json:"remaining_ms"`
	Status      uint8  `json:"status"`
	TotalRTTUS  int64  `json:"total_rtt_us"`
	Error       string `json:"error,omitempty"`
}

// NodeKVDigestReport summarizes a node's binary KV replication mesh state, bucketed repair & GC stats.
type NodeKVDigestReport struct {
	Node               string `json:"node"`
	LiveKeys           uint32 `json:"live_keys"`
	ActiveLocks        uint32 `json:"active_locks"`
	LamportTS          uint64 `json:"lamport_ts"`
	StateDigestHex     string `json:"state_digest_hex"`
	SyncSent           uint64 `json:"sync_sent"`
	SyncApplied        uint64 `json:"sync_applied"`
	AuthRejected       uint64 `json:"auth_rejected"`
	AntiEntropyRepairs uint64 `json:"anti_entropy_repairs"`
	KeysRepaired       uint64 `json:"keys_repaired"`
	BlobsReceived      uint64 `json:"blobs_received"`
	AssembliesTracked  uint32 `json:"assemblies_tracked"`
	EvictedEntries     uint64 `json:"evicted_entries"`
	PeerCount          uint32 `json:"peer_count"`
	TotalRTTUS         int64  `json:"total_rtt_us"`
	Error              string `json:"error,omitempty"`
}

// KernelForwardReport captures a zero-copy XDP-to-XDP 2-node triangular neural inference
// (coord -> SourceNode XDP -> TargetNode XDP -> coord) across L2 or routed L3 subnets.
type KernelForwardReport struct {
	SourceNode     string  `json:"source_node"`
	TargetNode     string  `json:"target_node"`
	ReplyFromIP    string  `json:"reply_from_ip"`
	HoppedInKernel bool    `json:"hopped_in_kernel"`
	FIBRouted      bool    `json:"fib_routed"`
	ARPFallback    bool    `json:"arp_fallback"`
	ACKVerified    bool    `json:"ack_verified"`
	Hop1Pred       uint8   `json:"hop1_pred"`
	Hop1Conf       uint8   `json:"hop1_conf"`
	Hop1Slot       uint8   `json:"hop1_slot"`
	Hop1Model      uint8   `json:"hop1_model"`
	Hop2Pred       uint8   `json:"hop2_pred"`
	Hop2Class      string  `json:"hop2_class"`
	Hop2Conf       uint8   `json:"hop2_conf"`
	Hop2Logits     [8]int8 `json:"hop2_logits"`
	TotalRTTUS     int64   `json:"total_rtt_us"`
}

// NodePluginTelemetryReport captures live in-kernel plugin telemetry and active model state.
type NodePluginTelemetryReport struct {
	Node          string                       `json:"node"`
	ActiveSlot    uint8                        `json:"active_slot"`
	ConfThreshold uint8                        `json:"conf_threshold"`
	InlineEnforce bool                         `json:"inline_enforce"`
	UpdateSeq     uint32                       `json:"update_seq"`
	MicroUpdates  uint32                       `json:"micro_updates"`
	Slots         []synbpf.PluginSlotTelemetry `json:"slots"`
	TotalRTTUS    int64                        `json:"total_rtt_us"`
	Error         string                       `json:"error,omitempty"`
}

// NodeAdaptReport captures the outcome of a closed-loop adaptation config or coordinated micro-update.
type NodeAdaptReport struct {
	Node          string `json:"node"`
	Mode          string `json:"mode"`
	ActiveSlot    uint8  `json:"active_slot,omitempty"`
	ConfThreshold uint8  `json:"conf_threshold,omitempty"`
	TargetClass   uint8  `json:"target_class,omitempty"`
	MicroUpdates  uint32 `json:"micro_updates,omitempty"`
	FencingToken  uint64 `json:"fencing_token,omitempty"`
	Message       string `json:"message,omitempty"`
	Status        uint8  `json:"status"`
	TotalRTTUS    int64  `json:"total_rtt_us"`
	Error         string `json:"error,omitempty"`
}

type pendingKey struct {
	ip      string
	taskSeq uint32
}

// replayWindow implements an O(1)-memory 256-sequence sliding anti-replay bitmap per node
// (40 bytes/node forever, eliminating unbounded replay-history memory growth).
type replayWindow struct {
	init   bool
	maxSeq uint32
	bits   [4]uint64
}

func (rw *replayWindow) seenOrOld(seq uint32) bool {
	if !rw.init {
		return false
	}
	if seq > rw.maxSeq {
		return false
	}
	diff := rw.maxSeq - seq
	if diff >= 256 {
		return true // older than 256-seq replay window
	}
	return (rw.bits[diff/64] & (1 << (diff % 64))) != 0
}

func (rw *replayWindow) mark(seq uint32) {
	if !rw.init {
		rw.init = true
		rw.maxSeq = seq
		rw.bits = [4]uint64{1, 0, 0, 0}
		return
	}
	if seq > rw.maxSeq {
		shift := seq - rw.maxSeq
		if shift >= 256 {
			rw.bits = [4]uint64{1, 0, 0, 0}
		} else {
			for s := uint32(0); s < shift; s++ {
				rw.bits[3] = (rw.bits[3] << 1) | (rw.bits[2] >> 63)
				rw.bits[2] = (rw.bits[2] << 1) | (rw.bits[1] >> 63)
				rw.bits[1] = (rw.bits[1] << 1) | (rw.bits[0] >> 63)
				rw.bits[0] <<= 1
			}
			rw.bits[0] |= 1
		}
		rw.maxSeq = seq
		return
	}
	diff := rw.maxSeq - seq
	if diff < 256 {
		rw.bits[diff/64] |= 1 << (diff % 64)
	}
}

// Coordinator fans out SipHash-authenticated binary OP_SWARM_INTENT & OP_PLUGIN_EXEC frames
// across a swarm of XDP nodes in parallel and cryptographically verifies both XDP_TX ACKs
// and SipHash-signed 264-byte binary SwarmResult datagrams.
type Coordinator struct {
	nodes     []NodeEndpoint
	nodeIPs   map[string]struct{}
	k0, k1    uint64
	timeout   time.Duration
	retries   int
	replyConn *net.UDPConn
	replyPort uint16

	taskSeq atomic.Uint32

	xdpVerified  atomic.Uint64
	xdpRejected  atomic.Uint64
	resVerified  atomic.Uint64
	resAuthRej   atomic.Uint64
	resReplayRej atomic.Uint64

	pendMu    sync.Mutex
	pending   map[pendingKey]chan wire.SwarmResult
	replays   map[string]*replayWindow
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewCoordinator(nodes []NodeEndpoint, k0, k1 uint64, timeout time.Duration, retries int) (*Coordinator, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("swarm coordinator requires at least one node")
	}
	if k0 == 0 && k1 == 0 {
		return nil, wire.ErrZeroAuthKey
	}
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	resolved := make([]NodeEndpoint, len(nodes))
	nodeIPs := make(map[string]struct{}, len(nodes))
	for i, n := range nodes {
		ua, err := net.ResolveUDPAddr("udp4", n.Addr)
		if err != nil {
			return nil, fmt.Errorf("resolve node %s (%s): %w", n.Name, n.Addr, err)
		}
		n.ip = ua.IP.String()
		nodeIPs[n.ip] = struct{}{}
		if n.Name == "" {
			n.Name = fmt.Sprintf("node-%d", i+1)
		}
		resolved[i] = n
	}

	rconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("listen swarm reply socket: %w", err)
	}
	rport := uint16(rconn.LocalAddr().(*net.UDPAddr).Port)

	c := &Coordinator{
		nodes:     resolved,
		nodeIPs:   nodeIPs,
		k0:        k0,
		k1:        k1,
		timeout:   timeout,
		retries:   retries,
		replyConn: rconn,
		replyPort: rport,
		pending:   make(map[pendingKey]chan wire.SwarmResult),
		replays:   make(map[string]*replayWindow),
		done:      make(chan struct{}),
	}
	// Seed taskSeq from UnixSeconds << 10 so restarted coordinators stay ahead of XDP's
	// 64-entry RFC-1982 sliding replay window across restarts and wrap safely across 32-bit bounds.
	seed := uint32((time.Now().Unix() << 10) & 0xFFFFFFFF)
	if seed < 1000 {
		seed = 1000
	}
	c.taskSeq.Store(seed)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.recvLoop()
	}()
	return c, nil
}

func (c *Coordinator) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.replyConn.Close()
		c.wg.Wait()
	})
	return err
}

func (c *Coordinator) Nodes() []NodeEndpoint {
	return append([]NodeEndpoint(nil), c.nodes...)
}

func (c *Coordinator) ReplyPort() uint16 {
	return c.replyPort
}

func (c *Coordinator) ReturnAuthStats() ReturnAuthStats {
	return ReturnAuthStats{
		XDPVerified:          c.xdpVerified.Load(),
		XDPRejected:          c.xdpRejected.Load(),
		ResultVerified:       c.resVerified.Load(),
		ResultAuthRejected:   c.resAuthRej.Load(),
		ResultReplayRejected: c.resReplayRej.Load(),
	}
}

func (c *Coordinator) recvLoop() {
	buf := make([]byte, 512)
	for {
		n, raddr, err := c.replyConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-c.done:
				return
			default:
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		if raddr == nil {
			continue
		}
		ipStr := raddr.IP.String()
		if _, allowed := c.nodeIPs[ipStr]; !allowed {
			c.resAuthRej.Add(1)
			continue
		}
		res, err := wire.UnmarshalSwarmResultVerified(buf[:n], c.k0, c.k1)
		if err != nil {
			c.resAuthRej.Add(1)
			continue
		}
		key := pendingKey{ip: ipStr, taskSeq: res.TaskSeq}
		c.pendMu.Lock()
		rw := c.replays[ipStr]
		if rw == nil {
			rw = &replayWindow{}
			c.replays[ipStr] = rw
		}
		if rw.seenOrOld(res.TaskSeq) {
			c.pendMu.Unlock()
			c.resReplayRej.Add(1)
			continue
		}
		ch, ok := c.pending[key]
		if ok {
			delete(c.pending, key)
			rw.mark(res.TaskSeq)
		}
		c.pendMu.Unlock()
		if ok {
			c.resVerified.Add(1)
			select {
			case ch <- res:
			default:
			}
		} else {
			c.resReplayRej.Add(1)
		}
	}
}

func (c *Coordinator) selectNodes(names []string) ([]NodeEndpoint, error) {
	if len(names) == 0 {
		return c.nodes, nil
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	var matched []NodeEndpoint
	for _, node := range c.nodes {
		if want[node.Name] || want[node.Addr] || want["all"] {
			matched = append(matched, node)
		}
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("no swarm nodes matched %v", names)
	}
	return matched, nil
}

func (c *Coordinator) PingAll(targets []string) ([]NodePingReport, error) {
	nodes, err := c.selectNodes(targets)
	if err != nil {
		return nil, err
	}
	reports := make([]NodePingReport, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Add(1)
		go func(idx int, nd NodeEndpoint) {
			defer wg.Done()
			cl, err := client.DialV2(nd.Addr, c.timeout, c.retries, 1)
			if err != nil {
				reports[idx] = NodePingReport{Node: nd.Name, Addr: nd.Addr, Error: err.Error()}
				return
			}
			defer cl.Close()
			rep, err := cl.Exchange(wire.NewV2Ping(cl.NextSeq(), 0))
			if err != nil {
				reports[idx] = NodePingReport{Node: nd.Name, Addr: nd.Addr, Error: err.Error()}
				return
			}
			kt, slot, _ := rep.Frame.DecodePing()
			reports[idx] = NodePingReport{
				Node:       nd.Name,
				Addr:       nd.Addr,
				OK:         true,
				RTTUS:      rep.RTT.Microseconds(),
				ActiveSlot: slot,
				KernelNS:   kt,
			}
		}(i, node)
	}
	wg.Wait()
	return reports, nil
}

// DispatchLatent fans out a SipHash-authenticated int8[64] latent intent + binary operand
// in parallel to all selected swarm nodes and returns both XDP routing and actuator results.
func (c *Coordinator) DispatchLatent(targets []string, modelID, subop uint8, latent [wire.V2InDim]int8, operand []byte) ([]NodeActionReport, error) {
	nodes, err := c.selectNodes(targets)
	if err != nil {
		return nil, err
	}

	reports := make([]NodeActionReport, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Add(1)
		go func(idx int, nd NodeEndpoint) {
			defer wg.Done()
			tseq := c.taskSeq.Add(1)
			reports[idx] = c.dispatchOne(nd, tseq, modelID, subop, latent, operand)
		}(i, node)
	}
	wg.Wait()
	return reports, nil
}

func (c *Coordinator) dispatchOne(nd NodeEndpoint, taskSeq uint32, modelID, subop uint8, latent [wire.V2InDim]int8, operand []byte) NodeActionReport {
	rep := NodeActionReport{
		Node:    nd.Name,
		Addr:    nd.Addr,
		TaskSeq: taskSeq,
	}

	key := pendingKey{ip: nd.ip, taskSeq: taskSeq}
	resCh := make(chan wire.SwarmResult, 1)
	c.pendMu.Lock()
	c.pending[key] = resCh
	c.pendMu.Unlock()
	defer func() {
		c.pendMu.Lock()
		delete(c.pending, key)
		c.pendMu.Unlock()
	}()

	cl, err := client.DialV2(nd.Addr, c.timeout, c.retries, taskSeq)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	defer cl.Close()

	totalStart := time.Now()
	frame := wire.NewV2SwarmIntent(taskSeq, modelID, c.k0, c.k1, taskSeq, c.replyPort, subop, latent, operand)
	ack, err := cl.Exchange(frame)
	if err != nil {
		rep.Error = fmt.Sprintf("xdp intent exchange: %v", err)
		return rep
	}

	if !wire.VerifyV2ReplyMAC32(c.k0, c.k1, ack.Frame) {
		c.xdpRejected.Add(1)
		rep.Error = "xdp intent ACK SipHash-2-4 verification failed"
		return rep
	}
	c.xdpVerified.Add(1)
	rep.XDPACKVerified = true

	item, dispatched, rejConf := ack.Frame.DecodeSwarmIntentAck()
	rep.XDPDecodedClass = item.PredClass
	if int(item.PredClass) < len(nn.SwarmActionNames) {
		rep.XDPActionName = nn.SwarmActionNames[item.PredClass]
	}
	rep.XDPConfidence = item.Confidence
	rep.XDPDispatched = dispatched
	rep.XDPRejectedConf = rejConf
	rep.XDPConfThresh = ack.Frame.Body[14]
	rep.XDPRTTUS = ack.RTT.Microseconds()

	if !dispatched {
		rep.TotalRTTUS = time.Since(totalStart).Microseconds()
		if rejConf {
			rep.Error = fmt.Sprintf("rejected by XDP confidence gate (conf=%d < threshold=%d)", item.Confidence, rep.XDPConfThresh)
		}
		return rep
	}

	waitTimer := time.NewTimer(c.timeout)
	defer waitTimer.Stop()
	select {
	case res := <-resCh:
		rep.TotalRTTUS = time.Since(totalStart).Microseconds()
		rep.ActuatorStatus = res.Status
		rep.ActuatorExecUS = res.ExecUS
		rep.StateVec = int8ToInts(res.StateVec[:])
		if res.DataLen > 0 && int(res.DataLen) <= len(res.Data) {
			raw := res.Data[:res.DataLen]
			rep.DataHex = hex.EncodeToString(raw)
			if isPrintableUTF8(raw) {
				rep.DataUTF8 = string(raw)
			}
		}
	case <-waitTimer.C:
		rep.TotalRTTUS = time.Since(totalStart).Microseconds()
		rep.Error = "timed out waiting for node actuator binary result"
	case <-c.done:
		rep.TotalRTTUS = time.Since(totalStart).Microseconds()
		rep.Error = "coordinator closed"
	}
	return rep
}

// LatentRelay executes srcAction on srcNode, captures its raw quantized int8[64] state vector,
// and feeds that binary latent vector directly into dstNode's XDP 3-layer MLP with zero prose.
func (c *Coordinator) LatentRelay(srcName, dstName string, srcModelID, dstModelID, srcAction uint8, operand []byte) (LatentRelayReport, error) {
	if int(srcAction) >= len(nn.SwarmActionNames) {
		return LatentRelayReport{}, fmt.Errorf("invalid srcAction %d (must be 0..%d)", srcAction, len(nn.SwarmActionNames)-1)
	}
	if srcModelID >= wire.V2MaxModels || dstModelID >= wire.V2MaxModels {
		return LatentRelayReport{}, fmt.Errorf("model_id out of range [0..%d]", wire.V2MaxModels-1)
	}
	srcNodes, err := c.selectNodes([]string{srcName})
	if err != nil {
		return LatentRelayReport{}, fmt.Errorf("source node: %w", err)
	}
	dstNodes, err := c.selectNodes([]string{dstName})
	if err != nil {
		return LatentRelayReport{}, fmt.Errorf("target node: %w", err)
	}

	start := time.Now()
	latentReq := nn.EncodeLatentIntent(srcAction, 0, 0)
	srcReports, err := c.DispatchLatent([]string{srcNodes[0].Name}, srcModelID, 0, latentReq, operand)
	if err != nil {
		return LatentRelayReport{}, err
	}
	if srcReports[0].Error != "" || len(srcReports[0].StateVec) != wire.V2InDim {
		return LatentRelayReport{}, fmt.Errorf("source node %s failed: %s", srcName, srcReports[0].Error)
	}

	var relayed [wire.V2InDim]int8
	for i := 0; i < wire.V2InDim; i++ {
		relayed[i] = int8(srcReports[0].StateVec[i])
	}

	cl, err := client.DialV2(dstNodes[0].Addr, c.timeout, c.retries, c.taskSeq.Add(1))
	if err != nil {
		return LatentRelayReport{}, err
	}
	defer cl.Close()

	ack, err := cl.Exchange(wire.NewV2Infer(cl.NextSeq(), dstModelID, relayed))
	if err != nil {
		return LatentRelayReport{}, fmt.Errorf("target node %s OP_INFER: %w", dstName, err)
	}
	item := ack.Frame.DecodeInferResults()[0]
	clsName := "unknown"
	if int(item.PredClass) < len(nn.V2ClassNames) {
		clsName = nn.V2ClassNames[item.PredClass]
	}

	return LatentRelayReport{
		SourceNode:   srcNodes[0].Name,
		SourceAction: nn.SwarmActionNames[srcAction],
		TargetNode:   dstNodes[0].Name,
		TargetModel:  dstModelID,
		TargetPred:   item.PredClass,
		TargetClass:  clsName,
		TargetConf:   item.Confidence,
		TargetLogits: item.Logits,
		RelayRTTUS:   time.Since(start).Microseconds(),
		LatentVec:    srcReports[0].StateVec,
	}, nil
}

// PluginExecReport summarizes one node's direct SipHash-verified XDP_TX reply from a hot-plugged kernel module.
type PluginExecReport struct {
	Node        string         `json:"node"`
	Addr        string         `json:"addr"`
	Slot        uint8          `json:"slot"`
	Loaded      bool           `json:"loaded"`
	ACKVerified bool           `json:"ack_verified"`
	PluginID    uint8          `json:"plugin_id"`
	PluginName  string         `json:"plugin_name"`
	RTTUS       int64          `json:"rtt_us"`
	Fields      map[string]any `json:"fields,omitempty"`
	Error       string         `json:"error,omitempty"`
}

// LoadPlugin dynamically hot-plugs a named eBPF XDP module into slot (0..7) across selected nodes
// via SipHash-authenticated OP_SWARM_INTENT without restarting the data plane.
func (c *Coordinator) LoadPlugin(targets []string, slot uint8, moduleName string, param0, param1 uint32) ([]NodeActionReport, error) {
	return c.LoadPluginWithAdapt(targets, slot, moduleName, param0, param1, 0, 0)
}

// LoadPluginWithAdapt hot-plugs a module with autonomous kernel-space threshold adaptation
// and optional secondary parameter param2 (e.g. dual-signature DPI).
func (c *Coordinator) LoadPluginWithAdapt(targets []string, slot uint8, moduleName string, param0, param1, adaptThresh, adaptStep uint32, extraParam ...uint32) ([]NodeActionReport, error) {
	if slot >= wire.V2MaxPlugins {
		return nil, fmt.Errorf("plugin slot %d out of range [0..%d]", slot, wire.V2MaxPlugins-1)
	}
	key := fmt.Sprintf("%d:%s", slot, moduleName)
	var param2 uint32
	if len(extraParam) > 0 {
		param2 = extraParam[0]
	}
	var val [20]byte
	binary.BigEndian.PutUint32(val[0:4], param0)
	binary.BigEndian.PutUint32(val[4:8], param1)
	binary.BigEndian.PutUint32(val[8:12], adaptThresh)
	binary.BigEndian.PutUint32(val[12:16], adaptStep)
	binary.BigEndian.PutUint32(val[16:20], param2)
	operand, err := wire.EncodeBinaryOperand([]byte(key), val[:])
	if err != nil {
		return nil, err
	}
	return c.DispatchLatent(targets, 0, wire.SwarmSubopPluginLoad, nn.EncodeLatentIntent(nn.SwarmActNetPolicy, 0, 0), operand)
}

// UnloadPlugin removes the dynamically loaded eBPF module from slot (0..7) across selected nodes.
func (c *Coordinator) UnloadPlugin(targets []string, slot uint8) ([]NodeActionReport, error) {
	if slot >= wire.V2MaxPlugins {
		return nil, fmt.Errorf("plugin slot %d out of range [0..%d]", slot, wire.V2MaxPlugins-1)
	}
	key := fmt.Sprintf("%d", slot)
	operand, err := wire.EncodeBinaryOperand([]byte(key), nil)
	if err != nil {
		return nil, err
	}
	return c.DispatchLatent(targets, 0, wire.SwarmSubopPluginUnload, nn.EncodeLatentIntent(nn.SwarmActNetPolicy, 0, 0), operand)
}

// ExecPlugin dispatches a SipHash-authenticated OP_PLUGIN_EXEC frame directly into the
// hot-plugged kernel eBPF module in slot (0..7) and cryptographically verifies its XDP_TX reply.
func (c *Coordinator) ExecPlugin(targets []string, slot uint8, payload []byte) ([]PluginExecReport, error) {
	if slot >= wire.V2MaxPlugins {
		return nil, fmt.Errorf("plugin slot %d out of range [0..%d]", slot, wire.V2MaxPlugins-1)
	}
	if len(payload) > wire.SwarmOperandMax {
		return nil, fmt.Errorf("plugin payload length %d exceeds max %d", len(payload), wire.SwarmOperandMax)
	}
	nodes, err := c.selectNodes(targets)
	if err != nil {
		return nil, err
	}
	reports := make([]PluginExecReport, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Add(1)
		go func(idx int, nd NodeEndpoint) {
			defer wg.Done()
			tseq := c.taskSeq.Add(1)
			cl, err := client.DialV2(nd.Addr, c.timeout, c.retries, tseq)
			if err != nil {
				reports[idx] = PluginExecReport{Node: nd.Name, Addr: nd.Addr, Slot: slot, Error: err.Error()}
				return
			}
			defer cl.Close()

			frame := wire.NewV2PluginExec(tseq, 0, c.k0, c.k1, tseq, slot, payload)
			rep, err := cl.Exchange(frame)
			if err != nil {
				reports[idx] = PluginExecReport{Node: nd.Name, Addr: nd.Addr, Slot: slot, Error: err.Error()}
				return
			}
			if !wire.VerifyV2ReplyMAC32(c.k0, c.k1, rep.Frame) {
				c.xdpRejected.Add(1)
				reports[idx] = PluginExecReport{Node: nd.Name, Addr: nd.Addr, Slot: slot, Error: "plugin XDP_TX reply SipHash-2-4 verification failed"}
				return
			}
			c.xdpVerified.Add(1)

			b := rep.Frame.Body
			if b[0] == wire.V2PluginNotLoaded {
				reports[idx] = PluginExecReport{
					Node:        nd.Name,
					Addr:        nd.Addr,
					Slot:        b[1],
					Loaded:      false,
					ACKVerified: true,
					RTTUS:       rep.RTT.Microseconds(),
				}
				return
			}
			pr := PluginExecReport{
				Node:        nd.Name,
				Addr:        nd.Addr,
				Slot:        b[1],
				Loaded:      true,
				ACKVerified: true,
				PluginID:    b[0],
				RTTUS:       rep.RTT.Microseconds(),
				Fields:      make(map[string]any),
			}
			switch b[0] {
			case 1:
				pr.PluginName = "mod_entropy_probe"
				pr.Fields["entropy_score"] = b[2]
				pr.Fields["high_entropy"] = (b[3] & 1) == 1
				pr.Fields["adapt_triggered"] = (b[3] & 0x80) != 0
				pr.Fields["len"] = binary.BigEndian.Uint32(b[4:8])
				pr.Fields["printable"] = binary.BigEndian.Uint32(b[8:12])
				pr.Fields["highbit"] = binary.BigEndian.Uint32(b[12:16])
				pr.Fields["zeros"] = binary.BigEndian.Uint32(b[16:20])
				pr.Fields["transitions"] = binary.BigEndian.Uint32(b[20:24])
			case 2:
				pr.PluginName = "mod_xor_cipher"
				pr.Fields["xor_key"] = b[2]
				pLen := binary.BigEndian.Uint32(b[4:8])
				if pLen > wire.SwarmOperandMax {
					pLen = wire.SwarmOperandMax
				}
				pr.Fields["len"] = pLen
				pr.Fields["fnv64_hex"] = fmt.Sprintf("%016x", binary.BigEndian.Uint64(b[8:16]))
				pr.Fields["transformed_hex"] = hex.EncodeToString(b[wire.SwarmOperandOffset : wire.SwarmOperandOffset+pLen])
			case 3:
				pr.PluginName = "mod_pattern_guard"
				pr.Fields["matched"] = b[2] == 1
				pr.Fields["adapt_triggered"] = (b[3] & 0x80) != 0
				pr.Fields["sig_mask"] = b[3] & 0x03
				pr.Fields["matches"] = binary.BigEndian.Uint32(b[4:8])
				pr.Fields["first_offset"] = binary.BigEndian.Uint32(b[8:12])
				pr.Fields["signature_hex"] = fmt.Sprintf("%08x", binary.BigEndian.Uint32(b[12:16]))
				pr.Fields["signature2_hex"] = fmt.Sprintf("%08x", binary.BigEndian.Uint32(b[16:20]))
			case 4:
				pr.PluginName = "mod_latency_beacon"
				pr.Fields["ktime_ns"] = binary.BigEndian.Uint64(b[4:12])
				pr.Fields["cpu_id"] = binary.BigEndian.Uint32(b[12:16])
				pr.Fields["ingress_ifindex"] = binary.BigEndian.Uint32(b[16:20])
				pr.Fields["hits"] = binary.BigEndian.Uint32(b[20:24])
			default:
				pr.PluginName = fmt.Sprintf("plugin_%d", b[0])
			}
			reports[idx] = pr
		}(i, node)
	}
	wg.Wait()
	return reports, nil
}

// KVDigest reads live peer-replicated binary KV mesh stats and 64-bit convergence digests.
func (c *Coordinator) KVDigest(targets []string) ([]NodeKVDigestReport, error) {
	rawReps, err := c.DispatchLatent(targets, 0, wire.SwarmSubopKVDigest, nn.EncodeLatentIntent(nn.SwarmActKVState, 0, 0), nil)
	if err != nil {
		return nil, err
	}
	out := make([]NodeKVDigestReport, len(rawReps))
	for i, r := range rawReps {
		d := NodeKVDigestReport{
			Node:       r.Node,
			TotalRTTUS: r.TotalRTTUS,
			Error:      r.Error,
		}
		if r.Error == "" && r.DataHex != "" {
			if raw, derr := hex.DecodeString(r.DataHex); derr == nil && len(raw) >= 52 {
				d.LiveKeys = binary.BigEndian.Uint32(raw[0:4])
				d.ActiveLocks = binary.BigEndian.Uint32(raw[4:8])
				d.LamportTS = binary.BigEndian.Uint64(raw[8:16])
				d.StateDigestHex = fmt.Sprintf("%016x", binary.BigEndian.Uint64(raw[16:24]))
				d.SyncSent = binary.BigEndian.Uint64(raw[24:32])
				d.SyncApplied = binary.BigEndian.Uint64(raw[32:40])
				d.AuthRejected = binary.BigEndian.Uint64(raw[40:48])
				d.PeerCount = binary.BigEndian.Uint32(raw[48:52])
				if len(raw) >= 68 {
					d.AntiEntropyRepairs = binary.BigEndian.Uint64(raw[52:60])
					d.BlobsReceived = binary.BigEndian.Uint64(raw[60:68])
				}
				if len(raw) >= 88 {
					d.KeysRepaired = binary.BigEndian.Uint64(raw[68:76])
					d.AssembliesTracked = binary.BigEndian.Uint32(raw[76:80])
					d.EvictedEntries = binary.BigEndian.Uint64(raw[80:88])
				}
			}
		}
		out[i] = d
	}
	return out, nil
}

// KernelForward executes a zero-copy XDP-to-XDP 2-node triangular neural pipeline:
// Coordinator -> SourceNode (3-layer MLP in XDP, rewrites L2/L3/L4) -> TargetNode (3-layer MLP in XDP)
// -> Coordinator directly from TargetNode's IP (zero userspace hops on either swarm node).
func (c *Coordinator) KernelForward(srcName, dstName string, peerSlot, srcModelID, dstModelID uint8, latent [wire.V2InDim]int8) (KernelForwardReport, error) {
	if peerSlot >= wire.V2MaxPeers {
		return KernelForwardReport{}, fmt.Errorf("peer_slot %d out of range [0..%d]", peerSlot, wire.V2MaxPeers-1)
	}
	if srcModelID >= wire.V2MaxModels || dstModelID >= wire.V2MaxModels {
		return KernelForwardReport{}, fmt.Errorf("model_id out of range [0..%d]", wire.V2MaxModels-1)
	}
	srcNodes, err := c.selectNodes([]string{srcName})
	if err != nil {
		return KernelForwardReport{}, fmt.Errorf("source node: %w", err)
	}
	dstNodes, err := c.selectNodes([]string{dstName})
	if err != nil {
		return KernelForwardReport{}, fmt.Errorf("target node: %w", err)
	}
	srcUDP, err := net.ResolveUDPAddr("udp4", srcNodes[0].Addr)
	if err != nil {
		return KernelForwardReport{}, err
	}

	// Unconnected UDP socket accepts the triangular XDP_TX reply arriving directly from TargetNode's IP!
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return KernelForwardReport{}, fmt.Errorf("open triangular UDP socket: %w", err)
	}
	defer sock.Close()

	start := time.Now()
	buf := make([]byte, 512)
	for attempt := 0; attempt <= c.retries; attempt++ {
		tseq := c.taskSeq.Add(1)
		req := wire.NewV2SwarmForward(tseq, srcModelID, c.k0, c.k1, tseq, peerSlot, dstModelID, latent)
		rawReq := req.MarshalBinary()
		_ = sock.SetWriteDeadline(time.Now().Add(c.timeout))
		if _, err := sock.WriteToUDP(rawReq, srcUDP); err != nil {
			return KernelForwardReport{}, err
		}
		deadline := time.Now().Add(c.timeout)
		for {
			_ = sock.SetReadDeadline(deadline)
			n, raddr, rerr := sock.ReadFromUDP(buf)
			if rerr != nil {
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
					break
				}
				return KernelForwardReport{}, rerr
			}
			resp, uerr := wire.UnmarshalV2(buf[:n])
			if uerr != nil || resp.Ack != tseq {
				// Ignore stray/unmatched datagrams within the same attempt deadline.
				continue
			}
			verified := wire.VerifyV2ReplyMAC32(c.k0, c.k1, resp)
			if !verified {
				c.xdpRejected.Add(1)
				return KernelForwardReport{}, fmt.Errorf("kernel forward reply SipHash-2-4 verification failed")
			}
			c.xdpVerified.Add(1)

			item := resp.DecodeInferResults()[0]
			clsName := "unknown"
			if int(item.PredClass) < len(nn.V2ClassNames) {
				clsName = nn.V2ClassNames[item.PredClass]
			}
			return KernelForwardReport{
				SourceNode:     srcNodes[0].Name,
				TargetNode:     dstNodes[0].Name,
				ReplyFromIP:    raddr.IP.String(),
				HoppedInKernel: resp.Body[12] == 1 && resp.Body[21] == 1,
				FIBRouted:      resp.Body[22] == 1,
				ARPFallback:    resp.Body[22] == 2,
				ACKVerified:    true,
				Hop1Pred:       resp.Body[16],
				Hop1Conf:       resp.Body[17],
				Hop1Slot:       resp.Body[18],
				Hop1Model:      resp.Body[19],
				Hop2Pred:       item.PredClass,
				Hop2Class:      clsName,
				Hop2Conf:       item.Confidence,
				Hop2Logits:     item.Logits,
				TotalRTTUS:     time.Since(start).Microseconds(),
			}, nil
		}
	}
	return KernelForwardReport{}, fmt.Errorf("kernel forward timed out waiting for triangular reply from %s", dstNodes[0].Addr)
}

// BlobSync triggers a multi-KB signed binary transfer (live 2,928-byte v2_model weight hot-swap
// or sandboxed file) from sourceNode to all peer nodes over the binary SYNK mesh.
func (c *Coordinator) BlobSync(sourceNode, kind, filePath string, modelID uint8) ([]NodeActionReport, error) {
	var key string
	var val []byte
	switch kind {
	case "model":
		key = "model"
		val = []byte{modelID & (wire.V2MaxModels - 1)}
	case "file":
		if filePath == "" {
			return nil, fmt.Errorf("blob_sync kind=file requires path")
		}
		key = "file:" + filePath
	default:
		return nil, fmt.Errorf("unsupported blob_sync kind %q (use model or file)", kind)
	}
	operand, err := wire.EncodeBinaryOperand([]byte(key), val)
	if err != nil {
		return nil, err
	}
	return c.DispatchLatent([]string{sourceNode}, 0, wire.SwarmSubopBlobSync, nn.EncodeLatentIntent(nn.SwarmActNetPolicy, 0, 0), operand)
}

// LockOp executes a distributed quorum lock acquire, release, or status inspection via XDP.
func (c *Coordinator) LockOp(targets []string, op, lockName string, ttlMS uint32, token uint64) ([]NodeLockReport, error) {
	var subop uint8
	var val []byte
	switch op {
	case "acquire":
		subop = wire.SwarmSubopLockAcquire
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ttlMS)
		val = b[:]
	case "release":
		subop = wire.SwarmSubopLockRelease
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], token)
		val = b[:]
	case "status":
		subop = wire.SwarmSubopLockStatus
	default:
		return nil, fmt.Errorf("unsupported lock op %q (use acquire, release, status)", op)
	}

	operand, err := wire.EncodeBinaryOperand([]byte(lockName), val)
	if err != nil {
		return nil, err
	}
	rawReps, err := c.DispatchLatent(targets, 0, subop, nn.EncodeLatentIntent(nn.SwarmActKVState, 0, 0), operand)
	if err != nil {
		return nil, err
	}
	out := make([]NodeLockReport, len(rawReps))
	for i, r := range rawReps {
		lr := NodeLockReport{
			Node:       r.Node,
			LockName:   lockName,
			Op:         op,
			Status:     r.ActuatorStatus,
			TotalRTTUS: r.TotalRTTUS,
			Error:      r.Error,
		}
		if r.Error == "" && r.DataHex != "" {
			if raw, derr := hex.DecodeString(r.DataHex); derr == nil {
				dec := decodeLockDecision(lockName, raw)
				lr.Acquired = dec.Acquired
				lr.Held = dec.Held
				lr.Holder = dec.Holder
				lr.Token = dec.Token
				lr.RemainingMS = dec.RemainingMS
			}
		}
		out[i] = lr
	}
	return out, nil
}

// PluginTelemetry reads live in-kernel plugin telemetry and active model state across target nodes.
func (c *Coordinator) PluginTelemetry(targets []string) ([]NodePluginTelemetryReport, error) {
	rawReps, err := c.DispatchLatent(targets, 0, wire.SwarmSubopPluginTelemetry, nn.EncodeLatentIntent(nn.SwarmActNetPolicy, 0, 0), nil)
	if err != nil {
		return nil, err
	}
	out := make([]NodePluginTelemetryReport, len(rawReps))
	for i, r := range rawReps {
		tr := NodePluginTelemetryReport{
			Node:       r.Node,
			TotalRTTUS: r.TotalRTTUS,
			Error:      r.Error,
		}
		if r.Error == "" && r.DataHex != "" {
			if raw, derr := hex.DecodeString(r.DataHex); derr == nil && len(raw) >= 12 {
				tr.ActiveSlot = raw[0]
				tr.ConfThreshold = raw[1]
				tr.InlineEnforce = raw[2] != 0
				tr.UpdateSeq = binary.BigEndian.Uint32(raw[4:8])
				tr.MicroUpdates = binary.BigEndian.Uint32(raw[8:12])
				for s := 0; s < wire.V2MaxPlugins; s++ {
					off := 12 + s*20
					if off+20 > len(raw) {
						break
					}
					if raw[off+1] == 0 && binary.BigEndian.Uint32(raw[off+4:off+8]) == 0 {
						continue
					}
					tr.Slots = append(tr.Slots, synbpf.PluginSlotTelemetry{
						Slot:        raw[off+0],
						Active:      raw[off+1] != 0,
						EWMAScore:   uint32(raw[off+2]),
						LastScore:   uint32(raw[off+3]),
						Hits:        binary.BigEndian.Uint32(raw[off+4 : off+8]),
						AnomalyHits: binary.BigEndian.Uint32(raw[off+8 : off+12]),
						AdaptThresh: binary.BigEndian.Uint32(raw[off+12 : off+16]),
						AdaptEvents: binary.BigEndian.Uint32(raw[off+16 : off+20]),
					})
				}
			}
		}
		out[i] = tr
	}
	return out, nil
}

// AdaptControl configures autonomous kernel-space plugin adaptation ("config") or triggers
// a lock-coordinated atomic double-buffered online micro-update ("apply").
func (c *Coordinator) AdaptControl(targets []string, mode string, slot uint8, adaptThresh, adaptStep uint32, targetClass uint8, biasDelta int32, confStep uint8) ([]NodeAdaptReport, error) {
	if mode == "" {
		mode = "apply"
	}
	var val []byte
	switch mode {
	case "config":
		if slot >= wire.V2MaxPlugins {
			return nil, fmt.Errorf("plugin slot %d out of range [0..%d]", slot, wire.V2MaxPlugins-1)
		}
		var b [12]byte
		binary.BigEndian.PutUint32(b[0:4], uint32(slot))
		binary.BigEndian.PutUint32(b[4:8], adaptThresh)
		binary.BigEndian.PutUint32(b[8:12], adaptStep)
		val = b[:]
	case "apply":
		if targetClass >= wire.V2OutDim {
			return nil, fmt.Errorf("target_class %d out of range [0..%d]", targetClass, wire.V2OutDim-1)
		}
		var b [6]byte
		b[0] = targetClass
		b[1] = confStep
		binary.BigEndian.PutUint32(b[2:6], uint32(biasDelta))
		val = b[:]
	default:
		return nil, fmt.Errorf("unsupported adapt mode %q (use config or apply)", mode)
	}

	operand, err := wire.EncodeBinaryOperand([]byte(mode), val)
	if err != nil {
		return nil, err
	}
	rawReps, err := c.DispatchLatent(targets, 0, wire.SwarmSubopAdaptTrigger, nn.EncodeLatentIntent(nn.SwarmActNetPolicy, 0, 0), operand)
	if err != nil {
		return nil, err
	}
	out := make([]NodeAdaptReport, len(rawReps))
	for i, r := range rawReps {
		ar := NodeAdaptReport{
			Node:       r.Node,
			Mode:       mode,
			Status:     r.ActuatorStatus,
			TotalRTTUS: r.TotalRTTUS,
			Message:    r.DataUTF8,
			Error:      r.Error,
		}
		if mode == "apply" && r.Error == "" && r.ActuatorStatus == wire.SwarmStatusOK && r.DataHex != "" {
			if raw, derr := hex.DecodeString(r.DataHex); derr == nil && len(raw) >= 16 {
				ar.ActiveSlot = raw[0]
				ar.ConfThreshold = raw[1]
				ar.TargetClass = raw[2]
				ar.MicroUpdates = binary.BigEndian.Uint32(raw[4:8])
				ar.FencingToken = binary.BigEndian.Uint64(raw[8:16])
			}
		}
		out[i] = ar
	}
	return out, nil
}

// PushPolicyAll broadcasts a SipHash-authenticated OP_POLICY_SET frame across selected nodes.
func (c *Coordinator) PushPolicyAll(targets []string, modelID uint8, policyMask uint32, inlineEnforce bool, evalStride, confThreshold, inlineModelID uint8) ([]NodePingReport, error) {
	nodes, err := c.selectNodes(targets)
	if err != nil {
		return nil, err
	}
	reports := make([]NodePingReport, len(nodes))
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Add(1)
		go func(idx int, nd NodeEndpoint) {
			defer wg.Done()
			tseq := c.taskSeq.Add(1)
			cl, err := client.DialV2(nd.Addr, c.timeout, c.retries, tseq)
			if err != nil {
				reports[idx] = NodePingReport{Node: nd.Name, Addr: nd.Addr, Error: err.Error()}
				return
			}
			defer cl.Close()
			frame := wire.NewV2PolicySet(tseq, modelID, c.k0, c.k1, tseq, policyMask, inlineEnforce, evalStride, confThreshold, inlineModelID)
			rep, err := cl.Exchange(frame)
			if err != nil {
				reports[idx] = NodePingReport{Node: nd.Name, Addr: nd.Addr, Error: err.Error()}
				return
			}
			if !wire.VerifyV2ReplyMAC32(c.k0, c.k1, rep.Frame) {
				c.xdpRejected.Add(1)
				reports[idx] = NodePingReport{Node: nd.Name, Addr: nd.Addr, Error: "policy reply SipHash-2-4 verification failed"}
				return
			}
			c.xdpVerified.Add(1)
			reports[idx] = NodePingReport{Node: nd.Name, Addr: nd.Addr, OK: true, RTTUS: rep.RTT.Microseconds()}
		}(i, node)
	}
	wg.Wait()
	return reports, nil
}

func int8ToInts(v []int8) []int {
	out := make([]int, len(v))
	for i, x := range v {
		out[i] = int(x)
	}
	return out
}

func isPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
