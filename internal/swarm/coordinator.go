package swarm

import (
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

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

type pendingKey struct {
	ip      string
	taskSeq uint32
}

// Coordinator fans out SipHash-authenticated binary OP_SWARM_INTENT frames across
// a swarm of XDP nodes in parallel and collects binary SwarmResult frames.
type Coordinator struct {
	nodes     []NodeEndpoint
	k0, k1    uint64
	timeout   time.Duration
	retries   int
	replyConn *net.UDPConn
	replyPort uint16

	taskSeq atomic.Uint32

	pendMu  sync.Mutex
	pending map[pendingKey]chan wire.SwarmResult
	done    chan struct{}
}

func NewCoordinator(nodes []NodeEndpoint, k0, k1 uint64, timeout time.Duration, retries int) (*Coordinator, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("swarm coordinator requires at least one node")
	}
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	resolved := make([]NodeEndpoint, len(nodes))
	for i, n := range nodes {
		ua, err := net.ResolveUDPAddr("udp4", n.Addr)
		if err != nil {
			return nil, fmt.Errorf("resolve node %s (%s): %w", n.Name, n.Addr, err)
		}
		n.ip = ua.IP.String()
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
		k0:        k0,
		k1:        k1,
		timeout:   timeout,
		retries:   retries,
		replyConn: rconn,
		replyPort: rport,
		pending:   make(map[pendingKey]chan wire.SwarmResult),
		done:      make(chan struct{}),
	}
	c.taskSeq.Store(1)
	go c.recvLoop()
	return c, nil
}

func (c *Coordinator) Close() error {
	close(c.done)
	return c.replyConn.Close()
}

func (c *Coordinator) Nodes() []NodeEndpoint {
	return append([]NodeEndpoint(nil), c.nodes...)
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
				continue
			}
		}
		res, err := wire.UnmarshalSwarmResult(buf[:n])
		if err != nil {
			continue
		}
		key := pendingKey{ip: raddr.IP.String(), taskSeq: res.TaskSeq}
		c.pendMu.Lock()
		ch, ok := c.pending[key]
		if ok {
			delete(c.pending, key)
		}
		c.pendMu.Unlock()
		if ok {
			select {
			case ch <- res:
			default:
			}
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

	item, dispatched, rejConf := ack.Frame.DecodeSwarmIntentAck()
	rep.XDPDecodedClass = item.PredClass
	if int(item.PredClass) < len(nn.SwarmActionNames) {
		rep.XDPActionName = nn.SwarmActionNames[item.PredClass]
	}
	rep.XDPConfidence = item.Confidence
	rep.XDPDispatched = dispatched
	rep.XDPRejectedConf = rejConf
	rep.XDPRTTUS = ack.RTT.Microseconds()

	if !dispatched {
		rep.TotalRTTUS = time.Since(totalStart).Microseconds()
		if rejConf {
			rep.Error = fmt.Sprintf("rejected by XDP confidence gate (conf=%d)", item.Confidence)
		}
		return rep
	}

	select {
	case res := <-resCh:
		rep.TotalRTTUS = time.Since(totalStart).Microseconds()
		rep.ActuatorStatus = res.Status
		rep.ActuatorExecUS = res.ExecUS
		rep.StateVec = int8ToInts(res.StateVec[:])
		if res.DataLen > 0 {
			raw := res.Data[:res.DataLen]
			rep.DataHex = hex.EncodeToString(raw)
			if isPrintableUTF8(raw) {
				rep.DataUTF8 = string(raw)
			}
		}
	case <-time.After(c.timeout):
		rep.TotalRTTUS = time.Since(totalStart).Microseconds()
		rep.Error = "timed out waiting for node actuator binary result"
	}
	return rep
}

// LatentRelay executes srcAction on srcNode, captures its raw quantized int8[64] state vector,
// and feeds that binary latent vector directly into dstNode's XDP 3-layer MLP with zero prose.
func (c *Coordinator) LatentRelay(srcName, dstName string, srcModelID, dstModelID, srcAction uint8, operand []byte) (LatentRelayReport, error) {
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
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
