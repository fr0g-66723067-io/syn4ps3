package wire

import "net"

// V2Stats holds aggregated per-CPU counters for the v2 tail-call MLP engine.
type V2Stats struct {
	RxValid       uint64 `json:"rx_valid"`
	TxOK          uint64 `json:"tx_ok"`
	PolicyDrop    uint64 `json:"policy_drop"`
	TailCalls     uint64 `json:"tail_calls"`
	WeightUpdate  uint64 `json:"weight_update"`
	AuthFail      uint64 `json:"auth_fail"`
	FlowPackets   uint64 `json:"flow_packets"`
	RingEmit      uint64 `json:"ring_emit"`
	RingDrop      uint64 `json:"ring_drop"`
	Err           uint64 `json:"err"`
	InlineAllow   uint64 `json:"inline_allow"`
	InlineDrop    uint64 `json:"inline_drop"`
	PolicySet     uint64 `json:"policy_set"`
	FlowReset     uint64 `json:"flow_reset"`
	SwarmDispatch uint64 `json:"swarm_dispatch"`
	SwarmReject   uint64 `json:"swarm_reject"`
	PluginCalls   uint64 `json:"plugin_calls"`
	PluginMisses  uint64 `json:"plugin_misses"`
	XDPForward    uint64 `json:"xdp_forward"`
	FIBHits       uint64 `json:"fib_hits"`
	FIBFallback   uint64 `json:"fib_fallback"`
	RingDropSwarm uint64 `json:"ring_drop_swarm"`
	RingDropFwd   uint64 `json:"ring_drop_fwd"`
	FlowErr       uint64 `json:"flow_err"`
	AllowlistPass uint64 `json:"allowlist_pass"`
}

// SwarmEvent is a decoded 216-byte binary dispatch record streamed from XDP v2_swarm_rb
// directly to the local sandboxed node actuator.
type SwarmEvent struct {
	TimestampNS uint64
	SrcIP       net.IP
	Seq         uint32
	TaskSeq     uint32
	SrcPort     uint16
	ReplyPort   uint16
	ModelID     uint8
	ActiveSlot  uint8
	PredClass   uint8
	Confidence  uint8
	OperandLen  uint16
	Subop       uint8
	Flags       uint8
	Logits      [8]int8
	Operand     []byte
}

// FwdFallbackEvent carries a complete 272-byte v2_msg handed off by XDP on cold-ARP NO_NEIGH.
type FwdFallbackEvent struct {
	DstIP   net.IP
	DstPort uint16
	Hop     uint8
	FibRC   uint8
	Frame   []byte
}

// PluginSlotTelemetry captures live in-kernel execution & adaptation counters for one plugin slot.
type PluginSlotTelemetry struct {
	Slot        uint8  `json:"slot"`
	Active      bool   `json:"active"`
	Param0      uint32 `json:"param0"`
	Param1      uint32 `json:"param1"`
	Param2      uint32 `json:"param2,omitempty"`
	Hits        uint32 `json:"hits"`
	AnomalyHits uint32 `json:"anomaly_hits"`
	EWMAScore   uint32 `json:"ewma_score"`
	LastScore   uint32 `json:"last_score"`
	AdaptThresh uint32 `json:"adapt_thresh"`
	AdaptStep   uint32 `json:"adapt_step"`
	AdaptEvents uint32 `json:"adapt_events"`
}

// ModelRuntimeState captures the live kernel control state for a model slot.
type ModelRuntimeState struct {
	ModelID       uint8  `json:"model_id"`
	ActiveSlot    uint32 `json:"active_slot"`
	ConfThreshold uint8  `json:"conf_threshold"`
	UpdateSeq     uint32 `json:"update_seq"`
	InlineEnforce bool   `json:"inline_enforce"`
	PolicyMask    uint32 `json:"policy_mask"`
}
