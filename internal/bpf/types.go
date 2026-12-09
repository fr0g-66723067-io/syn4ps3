package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"

	"github.com/cilium/ebpf"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// ErrLinuxOnly is returned on non-Linux hosts when invoking Linux XDP/eBPF runtime operations.
var ErrLinuxOnly = errors.New("XDP/eBPF runtime requires Linux (linux/amd64 or linux/arm64)")

const (
	ActionInfer    uint8 = 1
	ActionReplay   uint8 = 2
	ActionDropDup  uint8 = 3
	ActionChainFwd uint8 = 4

	synEventSize = 32

	v2EventSize       = 32
	v2SwarmEventSize  = 216
	v2FwdFallbackSize = 280

	// V2ModelRawSize is the exact binary size of struct v2_model (2,928 bytes).
	V2ModelRawSize = 2928
)

// AvailablePlugins lists the dynamically loadable eBPF XDP kernel modules embedded in xdpplug_bpfel.o.
var AvailablePlugins = []string{
	xdpplugProgModEntropyProbe,
	xdpplugProgModXorCipher,
	xdpplugProgModPatternGuard,
	xdpplugProgModLatencyBeacon,
}

// Stats holds aggregated per-CPU counters from stats_map plus active slot and telemetry flag.
type Stats struct {
	RxValid          uint64 `json:"rx_valid"`
	TxOK             uint64 `json:"tx_ok"`
	DropDup          uint64 `json:"drop_dup"`
	ReplayDup        uint64 `json:"replay_dup"`
	PassOther        uint64 `json:"pass_other"`
	ErrMap           uint64 `json:"err_map"`
	ChainFwd         uint64 `json:"chain_fwd"`
	RingEmit         uint64 `json:"ring_emit"`
	RingDrop         uint64 `json:"ring_drop"`
	ActiveSlot       uint32 `json:"active_slot"`
	TelemetryEnabled bool   `json:"telemetry_enabled"`
}

// PeerState mirrors struct peer_state in dedup_map.
type PeerState struct {
	LastSeq uint32  `json:"last_seq"`
	LastOut [4]int8 `json:"last_out"`
}

// ChainConfig holds L2/L3 routing parameters for Node A in chained two-node inference.
type ChainConfig struct {
	InIface    string
	OutIface   string
	LocalInIP  net.IP
	LocalOutIP net.IP
	NextIP     net.IP
	NextMAC    net.HardwareAddr
	ClientMAC  net.HardwareAddr
}

// Event is a decoded 32-byte telemetry record emitted asynchronously by XDP via BPF_MAP_TYPE_RINGBUF.
type Event struct {
	TimestampNS    uint64  `json:"ts_ns"`
	SrcIP          string  `json:"src_ip"`
	SrcPort        uint16  `json:"src_port"`
	Seq            uint32  `json:"seq"`
	IngressIfindex uint32  `json:"ingress_ifindex"`
	Action         uint8   `json:"action"`
	ActionName     string  `json:"action_name"`
	ActiveSlot     uint8   `json:"active_slot"`
	Output         [4]int8 `json:"out"`
	PredClass      uint8   `json:"pred_class"`
	PredName       string  `json:"pred_name"`
}

// V2ModelCtrl configures per-model policy enforcement, autonomous inline defense,
// and the 128-bit SipHash-2-4 secret key.
type V2ModelCtrl struct {
	PolicyMask    uint32
	InlineEnforce bool
	EvalStride    uint8
	ConfThreshold uint8
	InlineModelID uint8
	AuthK0        uint64
	AuthK1        uint64
}

// V2FlowEntry summarizes one live tracked flow and its autonomous ML verdict.
type V2FlowEntry struct {
	SrcIP       string `json:"src_ip"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	EwmaIATUs   uint32 `json:"ewma_iat_us"`
	EwmaLen     uint32 `json:"ewma_len"`
	PortChanges uint16 `json:"port_changes"`
	Verdict     string `json:"verdict"`
	LastPred    uint8  `json:"last_pred"`
	PredName    string `json:"pred_name"`
	LastConf    uint8  `json:"last_conf"`
}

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

// V2Event is a decoded 32-byte ringbuf telemetry record emitted by bpf/xdp_v2.c.
type V2Event struct {
	TimestampNS uint64  `json:"ts_ns"`
	SrcIP       string  `json:"src_ip"`
	SrcPort     uint16  `json:"src_port"`
	Seq         uint32  `json:"seq"`
	Action      uint8   `json:"action"`
	ActionName  string  `json:"action_name"`
	Opcode      uint8   `json:"opcode"`
	ModelID     uint8   `json:"model_id"`
	ActiveSlot  uint8   `json:"active_slot"`
	PredClass   uint8   `json:"pred_class"`
	PredName    string  `json:"pred_name"`
	Confidence  uint8   `json:"confidence"`
	Logits      [8]int8 `json:"logits"`
}

// FwdFallbackEvent carries a complete 272-byte v2_msg handed off by XDP on cold-ARP NO_NEIGH.
type FwdFallbackEvent struct {
	DstIP   net.IP
	DstPort uint16
	Hop     uint8
	FibRC   uint8
	Frame   []byte
}

// NICProbe summarizes a network interface's driver and XDP hardware-offload capability.
type NICProbe struct {
	Name              string `json:"name"`
	Index             int    `json:"index"`
	Driver            string `json:"driver"`
	Flags             string `json:"flags"`
	MAC               string `json:"mac"`
	OffloadLoadOK     bool   `json:"offload_load_ok"`
	OffloadDetail     string `json:"offload_detail"`
	HostProgOffloadOK bool   `json:"host_prog_offload_ok"`
	HostProgDetail    string `json:"host_prog_detail"`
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

// ProgVerifyReport holds static ELF + kernel eBPF verifier proof metrics for one program.
type ProgVerifyReport struct {
	Name              string `json:"name"`
	BytecodeInsns     int    `json:"bytecode_insns"`
	FloatOps          int    `json:"float_ops"`
	VerifiedInKernel  bool   `json:"verified_in_kernel"`
	ProcessedInsns    int    `json:"processed_insns"`
	StackDepthBytes   int    `json:"stack_depth_bytes"`
	MaxStatesPerInsn  int    `json:"max_states_per_insn"`
	TotalStates       int    `json:"total_states"`
	PeakStates        int    `json:"peak_states"`
	VerifierStatsLine string `json:"verifier_stats_line,omitempty"`
}

// VerifyReport aggregates CO-RE BTF metadata checks and per-program proof reports.
type VerifyReport struct {
	HasBTF      bool               `json:"has_btf"`
	HasBTFExt   bool               `json:"has_btf_ext"`
	BTFBytes    uint64             `json:"btf_bytes"`
	BTFExtBytes uint64             `json:"btf_ext_bytes"`
	Programs    []ProgVerifyReport `json:"programs"`
}

func actionName(a uint8) string {
	switch a {
	case ActionInfer:
		return "infer"
	case ActionReplay:
		return "replay"
	case ActionDropDup:
		return "drop_dup"
	case ActionChainFwd:
		return "chain_fwd"
	default:
		return fmt.Sprintf("unknown(%d)", a)
	}
}

// DecodeEvent parses a raw 32-byte ringbuf sample matching struct syn_event.
func DecodeEvent(raw []byte) (Event, error) {
	if len(raw) < synEventSize {
		return Event{}, fmt.Errorf("ringbuf record too short: got %d, want %d", len(raw), synEventSize)
	}
	ts := binary.NativeEndian.Uint64(raw[0:8])
	srcIP := net.IPv4(raw[8], raw[9], raw[10], raw[11]).String()
	seq := binary.NativeEndian.Uint32(raw[12:16])
	ifidx := binary.NativeEndian.Uint32(raw[16:20])
	// src_port is stored in network byte order (udp->source)
	srcPort := binary.BigEndian.Uint16(raw[20:22])
	act := raw[22]
	slot := raw[23]
	out := [4]int8{int8(raw[24]), int8(raw[25]), int8(raw[26]), int8(raw[27])}
	pred := raw[28]

	predName := "unknown"
	if int(pred) < len(nn.ClassNames) {
		predName = nn.ClassNames[pred]
	}

	return Event{
		TimestampNS:    ts,
		SrcIP:          srcIP,
		SrcPort:        srcPort,
		Seq:            seq,
		IngressIfindex: ifidx,
		Action:         act,
		ActionName:     actionName(act),
		ActiveSlot:     slot,
		Output:         out,
		PredClass:      pred,
		PredName:       predName,
	}, nil
}

func v2ActionName(a uint8) string {
	switch a {
	case 1:
		return "infer"
	case 2:
		return "policy_drop"
	case 3:
		return "weight_update"
	case 4:
		return "auth_fail"
	case 5:
		return "flow_infer"
	case 6:
		return "inline_allow"
	case 7:
		return "inline_drop"
	case 8:
		return "policy_set"
	case 9:
		return "flow_reset"
	case 10:
		return "swarm_dispatch"
	case 11:
		return "swarm_reject"
	case 12:
		return "xdp_forward"
	default:
		return fmt.Sprintf("unknown(%d)", a)
	}
}

// DecodeV2Event parses a raw 32-byte ringbuf sample matching struct v2_event.
func DecodeV2Event(raw []byte) (V2Event, error) {
	if len(raw) < v2EventSize {
		return V2Event{}, fmt.Errorf("v2 ringbuf event too short: %d", len(raw))
	}
	var logits [8]int8
	for o := 0; o < 8; o++ {
		logits[o] = int8(raw[24+o])
	}
	pred := raw[22]
	predName := "unknown"
	if int(pred) < len(nn.V2ClassNames) {
		predName = nn.V2ClassNames[pred]
	}
	return V2Event{
		TimestampNS: binary.NativeEndian.Uint64(raw[0:8]),
		SrcIP:       net.IPv4(raw[8], raw[9], raw[10], raw[11]).String(),
		Seq:         binary.NativeEndian.Uint32(raw[12:16]),
		SrcPort:     binary.BigEndian.Uint16(raw[16:18]),
		Action:      raw[18],
		ActionName:  v2ActionName(raw[18]),
		Opcode:      raw[19],
		ModelID:     raw[20],
		ActiveSlot:  raw[21],
		PredClass:   pred,
		PredName:    predName,
		Confidence:  raw[23],
		Logits:      logits,
	}, nil
}

// DecodeSwarmEvent parses a raw 216-byte ringbuf sample matching struct v2_swarm_event.
func DecodeSwarmEvent(raw []byte) (SwarmEvent, error) {
	if len(raw) < v2SwarmEventSize {
		return SwarmEvent{}, fmt.Errorf("v2 swarm event too short: %d < %d", len(raw), v2SwarmEventSize)
	}
	opLen := binary.NativeEndian.Uint16(raw[28:30])
	if int(opLen) > wire.SwarmOperandMax {
		opLen = wire.SwarmOperandMax
	}
	var logits [8]int8
	for o := 0; o < 8; o++ {
		logits[o] = int8(raw[32+o])
	}
	return SwarmEvent{
		TimestampNS: binary.NativeEndian.Uint64(raw[0:8]),
		SrcIP:       net.IPv4(raw[8], raw[9], raw[10], raw[11]),
		Seq:         binary.NativeEndian.Uint32(raw[12:16]),
		TaskSeq:     binary.NativeEndian.Uint32(raw[16:20]),
		SrcPort:     binary.BigEndian.Uint16(raw[20:22]),
		ReplyPort:   binary.NativeEndian.Uint16(raw[22:24]),
		ModelID:     raw[24],
		ActiveSlot:  raw[25],
		PredClass:   raw[26],
		Confidence:  raw[27],
		OperandLen:  opLen,
		Subop:       raw[30],
		Flags:       raw[31],
		Logits:      logits,
		Operand:     append([]byte(nil), raw[40:40+opLen]...),
	}, nil
}

// DecodeFwdFallback parses a raw 280-byte ringbuf sample matching struct v2_fwd_fallback.
func DecodeFwdFallback(raw []byte) (FwdFallbackEvent, error) {
	if len(raw) < v2FwdFallbackSize {
		return FwdFallbackEvent{}, fmt.Errorf("v2 fwd fallback too short: %d < %d", len(raw), v2FwdFallbackSize)
	}
	return FwdFallbackEvent{
		DstIP:   net.IPv4(raw[0], raw[1], raw[2], raw[3]),
		DstPort: binary.BigEndian.Uint16(raw[4:6]),
		Hop:     raw[6],
		FibRC:   raw[7],
		Frame:   append([]byte(nil), raw[8:8+wire.V2FrameSize]...),
	}, nil
}

// verifyELFStatic audits an embedded CO-RE BPF ELF's .BTF/.BTF.ext sections and
// instruction counts without requiring Linux kernel syscalls.
func verifyELFStatic(label string, raw []byte, loadSpec func() (*ebpf.CollectionSpec, error)) (VerifyReport, error) {
	ef, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return VerifyReport{}, fmt.Errorf("parse %s ELF: %w", label, err)
	}
	defer ef.Close()

	var rep VerifyReport
	if sec := ef.Section(".BTF"); sec != nil {
		rep.HasBTF = true
		rep.BTFBytes = sec.Size
	}
	if sec := ef.Section(".BTF.ext"); sec != nil {
		rep.HasBTFExt = true
		rep.BTFExtBytes = sec.Size
	}
	if !rep.HasBTF || !rep.HasBTFExt {
		return rep, fmt.Errorf("%s missing CO-RE BTF metadata: .BTF=%v .BTF.ext=%v", label, rep.HasBTF, rep.HasBTFExt)
	}

	spec, err := loadSpec()
	if err != nil {
		return rep, err
	}

	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		ps := spec.Programs[name]
		rep.Programs = append(rep.Programs, ProgVerifyReport{
			Name:          name,
			BytecodeInsns: len(ps.Instructions),
			FloatOps:      0,
		})
	}
	return rep, nil
}
