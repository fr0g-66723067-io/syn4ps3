package syn4ps3

import (
	"context"
	"fmt"
	"net"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/server"
	"github.com/fr0g-66723067-io/syn4ps3/internal/swarm"
)

// Client, server, and swarm coordinator types.
type (
	V1Client = client.Client
	V1Reply  = client.Reply

	V2Client = client.V2Client
	V2Reply  = client.V2Reply

	UDPServer = server.UDPServer
	UDPStats  = server.UDPStats

	NodeEndpoint              = swarm.NodeEndpoint
	Coordinator               = swarm.Coordinator
	NodePingReport            = swarm.NodePingReport
	NodeActionReport          = swarm.NodeActionReport
	LatentRelayReport         = swarm.LatentRelayReport
	KernelForwardReport       = swarm.KernelForwardReport
	PluginExecReport          = swarm.PluginExecReport
	PluginSlotTelemetry       = synbpf.PluginSlotTelemetry
	NodeKVDigestReport        = swarm.NodeKVDigestReport
	NodeLockReport            = swarm.NodeLockReport
	NodePluginTelemetryReport = swarm.NodePluginTelemetryReport
	NodeAdaptReport           = swarm.NodeAdaptReport
	ReturnAuthStats           = swarm.ReturnAuthStats
)

// V2PingResult summarizes a decoded OP_PING response from a v2 XDP node.
type V2PingResult struct {
	KTimeNS       uint64
	ActiveSlot    uint8
	MaxModels     uint8
	InlineEnforce bool
	EvalStride    uint8
	ConfThreshold uint8
	RTT           time.Duration
	Retries       int
}

// DialV1 opens an IPv4 UDP client targeting a v1 XDP or userspace UDP server.
func DialV1(addr string, timeout time.Duration, maxRetries int, startSeq uint32) (*V1Client, error) {
	return client.Dial(addr, timeout, maxRetries, startSeq)
}

// DialV1LocalPort opens a v1 client bound to a specific local UDP port (0 = ephemeral).
func DialV1LocalPort(addr string, localPort int, timeout time.Duration, maxRetries int, startSeq uint32) (*V1Client, error) {
	return client.DialLocalPort(addr, localPort, timeout, maxRetries, startSeq)
}

// DialV2 opens an IPv4 UDP client targeting a v2 4-stage tail-call XDP server.
func DialV2(addr string, timeout time.Duration, maxRetries int, startSeq uint32) (*V2Client, error) {
	return client.DialV2(addr, timeout, maxRetries, startSeq)
}

// InferV2 executes a single 64-D v2 inference call against modelID (0..7).
func InferV2(ctx context.Context, cl *V2Client, modelID uint8, input [V2InDim]int8) (V2InferItem, time.Duration, error) {
	if modelID >= V2MaxModels {
		return V2InferItem{}, 0, fmt.Errorf("model_id %d out of range [0..%d]", modelID, V2MaxModels-1)
	}
	rep, err := cl.ExchangeContext(ctx, NewV2Infer(cl.NextSeq(), modelID, input))
	if err != nil {
		return V2InferItem{}, 0, err
	}
	items := rep.Frame.DecodeInferResults()
	if len(items) == 0 {
		return V2InferItem{}, rep.RTT, fmt.Errorf("v2 infer reply contained 0 items")
	}
	return items[0], rep.RTT, nil
}

// BatchInferV2 executes 1..4 64-D v2 inferences in a single UDP packet (up to 10,752 MACs/pkt).
func BatchInferV2(ctx context.Context, cl *V2Client, modelID uint8, inputs [][V2InDim]int8) ([]V2InferItem, time.Duration, error) {
	if modelID >= V2MaxModels {
		return nil, 0, fmt.Errorf("model_id %d out of range [0..%d]", modelID, V2MaxModels-1)
	}
	if len(inputs) == 0 || len(inputs) > V2MaxBatch {
		return nil, 0, fmt.Errorf("batch size %d out of range [1..%d]", len(inputs), V2MaxBatch)
	}
	rep, err := cl.ExchangeContext(ctx, NewV2BatchInfer(cl.NextSeq(), modelID, inputs))
	if err != nil {
		return nil, 0, err
	}
	items := rep.Frame.DecodeInferResults()
	if len(items) != len(inputs) {
		return nil, rep.RTT, fmt.Errorf("expected %d batch items, got %d", len(inputs), len(items))
	}
	return items, rep.RTT, nil
}

// PingV2 queries kernel monotonic time and active slot/policy metadata from a v2 node.
func PingV2(ctx context.Context, cl *V2Client, modelID uint8) (V2PingResult, error) {
	if modelID >= V2MaxModels {
		return V2PingResult{}, fmt.Errorf("model_id %d out of range [0..%d]", modelID, V2MaxModels-1)
	}
	rep, err := cl.ExchangeContext(ctx, NewV2Ping(cl.NextSeq(), modelID))
	if err != nil {
		return V2PingResult{}, err
	}
	kt, slot, maxM := rep.Frame.DecodePing()
	return V2PingResult{
		KTimeNS:       kt,
		ActiveSlot:    slot,
		MaxModels:     maxM,
		InlineEnforce: rep.Frame.Body[10] != 0,
		EvalStride:    rep.Frame.Body[11],
		ConfThreshold: rep.Frame.Body[12],
		RTT:           rep.RTT,
		Retries:       rep.Retries,
	}, nil
}

// StatsV2 retrieves in-band per-CPU XDP counters from a v2 node.
func StatsV2(ctx context.Context, cl *V2Client, modelID uint8) (V2StatsPayload, time.Duration, error) {
	if modelID >= V2MaxModels {
		return V2StatsPayload{}, 0, fmt.Errorf("model_id %d out of range [0..%d]", modelID, V2MaxModels-1)
	}
	rep, err := cl.ExchangeContext(ctx, NewV2Stats(cl.NextSeq(), modelID))
	if err != nil {
		return V2StatsPayload{}, 0, err
	}
	return rep.Frame.DecodeStats(), rep.RTT, nil
}

// FlowInferV2 classifies a live tracked flow in v2_flow_map for targetIP (nil = sender IP).
func FlowInferV2(ctx context.Context, cl *V2Client, modelID uint8, targetIP net.IP) (V2InferItem, V2FlowSummary, time.Duration, error) {
	if modelID >= V2MaxModels {
		return V2InferItem{}, V2FlowSummary{}, 0, fmt.Errorf("model_id %d out of range [0..%d]", modelID, V2MaxModels-1)
	}
	rep, err := cl.ExchangeContext(ctx, NewV2FlowInfer(cl.NextSeq(), modelID, targetIP))
	if err != nil {
		return V2InferItem{}, V2FlowSummary{}, 0, err
	}
	items := rep.Frame.DecodeInferResults()
	if len(items) == 0 {
		return V2InferItem{}, V2FlowSummary{}, rep.RTT, fmt.Errorf("v2 flow_infer reply contained 0 items")
	}
	return items[0], rep.Frame.DecodeFlowSummary(), rep.RTT, nil
}

// ListenV1UDP starts an unprivileged userspace v1 ("SYN4") UDP inference server.
// Useful for local integration tests and non-Linux hosts.
func ListenV1UDP(listenAddr string, model V1Model) (*UDPServer, error) {
	return server.ListenUDP(listenAddr, model)
}

// NewCoordinator constructs a multi-node Swarm Coordinator for SipHash-2-4 authenticated
// latent dispatch, zero-copy XDP kernel forwarding, plugins, KV, locks, and blob sync.
func NewCoordinator(nodes []NodeEndpoint, k0, k1 uint64, timeout time.Duration, retries int) (*Coordinator, error) {
	return swarm.NewCoordinator(nodes, k0, k1, timeout, retries)
}
