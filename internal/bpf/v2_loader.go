package bpf

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

const (
	v2StageL1 uint32 = 0
	v2StageL2 uint32 = 1
	v2StageL3 uint32 = 2

	v2StatRxValid       uint32 = 0
	v2StatTxOK          uint32 = 1
	v2StatPolicyDrop    uint32 = 2
	v2StatTailCalls     uint32 = 3
	v2StatWeightUpdate  uint32 = 4
	v2StatAuthFail      uint32 = 5
	v2StatFlowPackets   uint32 = 6
	v2StatRingEmit      uint32 = 7
	v2StatRingDrop      uint32 = 8
	v2StatErr           uint32 = 9
	v2StatInlineAllow   uint32 = 10
	v2StatInlineDrop    uint32 = 11
	v2StatPolicySet     uint32 = 12
	v2StatFlowReset     uint32 = 13
	v2StatSwarmDisp     uint32 = 14
	v2StatSwarmRej      uint32 = 15
	v2StatPluginCall    uint32 = 16
	v2StatPluginMiss    uint32 = 17
	v2StatXDPFwd        uint32 = 18
	v2StatFIBHit        uint32 = 19
	v2StatFIBFallback   uint32 = 20
	v2StatRingDropSwarm uint32 = 21
	v2StatRingDropFwd   uint32 = 22
	v2StatFlowErr       uint32 = 23

	v2EventSize       = 32
	v2SwarmEventSize  = 216
	v2FwdFallbackSize = 280
)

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

// V2Runner manages the 4-stage tail-called v2 XDP ML engine and hot-plugged kernel modules.
type V2Runner struct {
	objs      xdpv2Objects
	link      link.Link
	pinDir    string
	plugMu    sync.Mutex
	plugins   [wire.V2MaxPlugins]*ebpf.Program
	closeOnce sync.Once
	closeErr  error
}

func v2ModelToBPF(m nn.V2Model) xdpv2V2Model {
	return xdpv2V2Model{
		W1:     m.W1,
		B1:     m.B1,
		W2:     m.W2,
		B2:     m.B2,
		W3:     m.W3,
		B3:     m.B3,
		Shift1: m.Shift1,
		Shift2: m.Shift2,
		Shift3: m.Shift3,
		Flags:  m.Flags,
	}
}

func v2LutsToBPF(l nn.V2LUTs) xdpv2V2Luts {
	return xdpv2V2Luts{
		ActLut: l.ActLUT,
		ExpLut: l.ExpLUT,
	}
}

// LoadAndAttachV2 loads the 4-stage tail-called v2 XDP engine, populates LUTs,
// wires v2_progs (BPF_MAP_TYPE_PROG_ARRAY), loads up to 8 concurrent models,
// pins maps, and attaches xdp_v2_entry to ifaceName.
func LoadAndAttachV2(ifaceName, mode, pinDir string, models map[uint8]nn.V2Model, ctrls map[uint8]V2ModelCtrl) (*V2Runner, error) {
	// Validate models and control map IDs before allocating kernel resources.
	for mid, m := range models {
		if mid >= wire.V2MaxModels {
			return nil, fmt.Errorf("model_id %d >= %d", mid, wire.V2MaxModels)
		}
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("model_id %d: %w", mid, err)
		}
	}
	for mid := range ctrls {
		if mid >= wire.V2MaxModels {
			return nil, fmt.Errorf("ctrl model_id %d >= %d", mid, wire.V2MaxModels)
		}
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("lookup iface %q: %w", ifaceName, err)
	}
	flags, err := parseAttachMode(mode)
	if err != nil {
		return nil, err
	}

	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load xdpv2 objects: %w", err)
	}

	// 1. Populate activation & softmax exp LUTs
	zero := uint32(0)
	luts := v2LutsToBPF(nn.DefaultV2LUTs())
	if err := objs.V2LutMap.Update(&zero, &luts, ebpf.UpdateAny); err != nil {
		objs.Close()
		return nil, fmt.Errorf("populate v2_lut_map: %w", err)
	}

	// 2. Wire tail-call stages in BPF_MAP_TYPE_PROG_ARRAY
	stages := map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	}
	for idx, prog := range stages {
		fd := uint32(prog.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			objs.Close()
			return nil, fmt.Errorf("wire v2_progs[%d]: %w", idx, err)
		}
	}

	// 3. Populate all configured models (slot 0) and per-model control entries
	ctrlSet := make(map[uint8]bool, len(models)+len(ctrls)+1)
	for mid, m := range models {
		slot0Idx := uint32(mid) * 2
		bm := v2ModelToBPF(m)
		if err := objs.V2ModelMap.Update(&slot0Idx, &bm, ebpf.UpdateAny); err != nil {
			objs.Close()
			return nil, fmt.Errorf("init v2_model_map[%d]: %w", slot0Idx, err)
		}
		ctrlSet[mid] = true
	}
	for mid := range ctrls {
		ctrlSet[mid] = true
	}
	// Slot 0 ctrl always carries the node's shared SipHash key and inline defense config.
	ctrlSet[0] = true
	for mid := range ctrlSet {
		mc := ctrls[mid]
		key := uint32(mid)
		var inlineEn uint8
		if mc.InlineEnforce {
			inlineEn = 1
		}
		stride := mc.EvalStride
		if stride == 0 {
			stride = 8
		}
		bc := xdpv2V2ModelCtrl{
			ActiveSlot:    0,
			PolicyMask:    mc.PolicyMask,
			UpdateSeq:     0,
			InlineEnforce: inlineEn,
			EvalStride:    stride,
			ConfThreshold: mc.ConfThreshold,
			InlineModelId: mc.InlineModelID,
			AuthK0:        mc.AuthK0,
			AuthK1:        mc.AuthK1,
		}
		if err := objs.V2CtrlMap.Update(&key, &bc, ebpf.UpdateAny); err != nil {
			objs.Close()
			return nil, fmt.Errorf("init v2_ctrl_map[%d]: %w", mid, err)
		}
	}

	if pinDir != "" {
		if err := pinV2Maps(objs.xdpv2Maps, pinDir); err != nil {
			objs.Close()
			return nil, err
		}
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpV2Entry,
		Interface: iface.Index,
		Flags:     flags,
	})
	if err != nil {
		if pinDir != "" {
			unpinV2Maps(pinDir)
		}
		objs.Close()
		return nil, fmt.Errorf("attach xdp_v2_entry (%s) to %s: %w", mode, ifaceName, err)
	}

	return &V2Runner{
		objs:   objs,
		link:   xdpLink,
		pinDir: pinDir,
	}, nil
}

func (r *V2Runner) Stats() (V2Stats, error) {
	return readV2Stats(r.objs.V2StatsMap)
}

func (r *V2Runner) Close() error {
	r.closeOnce.Do(func() {
		var firstErr error
		r.plugMu.Lock()
		for i := range r.plugins {
			if r.plugins[i] != nil {
				_ = r.plugins[i].Close()
				r.plugins[i] = nil
			}
		}
		r.plugMu.Unlock()
		if r.link != nil {
			if err := r.link.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if r.pinDir != "" {
			unpinV2Maps(r.pinDir)
		}
		if err := r.objs.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.closeErr = firstErr
	})
	return r.closeErr
}

// HotSwapV2Pinned atomically hot-swaps modelID (0..7) by writing its inactive slot
// in v2_model_map and flipping v2_ctrl_map[modelID].ActiveSlot.
func HotSwapV2Pinned(pinDir string, modelID uint8, model nn.V2Model) (uint32, error) {
	if modelID >= wire.V2MaxModels {
		return 0, fmt.Errorf("model_id %d out of range [0..7]", modelID)
	}
	if err := model.Validate(); err != nil {
		return 0, err
	}

	mm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2ModelMap), nil)
	if err != nil {
		return 0, err
	}
	defer mm.Close()

	cm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2CtrlMap), nil)
	if err != nil {
		return 0, err
	}
	defer cm.Close()

	mid := uint32(modelID)
	var ctrl xdpv2V2ModelCtrl
	if err := cm.Lookup(&mid, &ctrl); err != nil {
		return 0, fmt.Errorf("lookup v2_ctrl_map[%d]: %w", modelID, err)
	}
	nextSlot := (ctrl.ActiveSlot & 1) ^ 1
	mapIdx := mid*2 + nextSlot
	bm := v2ModelToBPF(model)
	if err := mm.Update(&mapIdx, &bm, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("write v2_model_map[%d]: %w", mapIdx, err)
	}
	ctrl.ActiveSlot = nextSlot
	if err := cm.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
		return 0, fmt.Errorf("flip v2_ctrl_map[%d]: %w", modelID, err)
	}
	return nextSlot, nil
}

func ReadV2StatsPinned(pinDir string) (V2Stats, error) {
	sm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2StatsMap), nil)
	if err != nil {
		return V2Stats{}, err
	}
	defer sm.Close()
	return readV2Stats(sm)
}

func readV2Stats(statsMap *ebpf.Map) (V2Stats, error) {
	sum := func(idx uint32) (uint64, error) {
		var perCPU []uint64
		if err := statsMap.Lookup(&idx, &perCPU); err != nil {
			return 0, err
		}
		var tot uint64
		for _, v := range perCPU {
			tot += v
		}
		return tot, nil
	}
	var s V2Stats
	var err error
	if s.RxValid, err = sum(v2StatRxValid); err != nil {
		return s, err
	}
	if s.TxOK, err = sum(v2StatTxOK); err != nil {
		return s, err
	}
	if s.PolicyDrop, err = sum(v2StatPolicyDrop); err != nil {
		return s, err
	}
	if s.TailCalls, err = sum(v2StatTailCalls); err != nil {
		return s, err
	}
	if s.WeightUpdate, err = sum(v2StatWeightUpdate); err != nil {
		return s, err
	}
	if s.AuthFail, err = sum(v2StatAuthFail); err != nil {
		return s, err
	}
	if s.FlowPackets, err = sum(v2StatFlowPackets); err != nil {
		return s, err
	}
	if s.RingEmit, err = sum(v2StatRingEmit); err != nil {
		return s, err
	}
	if s.RingDrop, err = sum(v2StatRingDrop); err != nil {
		return s, err
	}
	if s.Err, err = sum(v2StatErr); err != nil {
		return s, err
	}
	if s.InlineAllow, err = sum(v2StatInlineAllow); err != nil {
		return s, err
	}
	if s.InlineDrop, err = sum(v2StatInlineDrop); err != nil {
		return s, err
	}
	if s.PolicySet, err = sum(v2StatPolicySet); err != nil {
		return s, err
	}
	if s.FlowReset, err = sum(v2StatFlowReset); err != nil {
		return s, err
	}
	if s.SwarmDispatch, err = sum(v2StatSwarmDisp); err != nil {
		return s, err
	}
	if s.SwarmReject, err = sum(v2StatSwarmRej); err != nil {
		return s, err
	}
	if s.PluginCalls, err = sum(v2StatPluginCall); err != nil {
		return s, err
	}
	if s.PluginMisses, err = sum(v2StatPluginMiss); err != nil {
		return s, err
	}
	if s.XDPForward, err = sum(v2StatXDPFwd); err != nil {
		return s, err
	}
	if s.FIBHits, err = sum(v2StatFIBHit); err != nil {
		return s, err
	}
	if s.FIBFallback, err = sum(v2StatFIBFallback); err != nil {
		return s, err
	}
	if s.RingDropSwarm, err = sum(v2StatRingDropSwarm); err != nil {
		return s, err
	}
	if s.RingDropFwd, err = sum(v2StatRingDropFwd); err != nil {
		return s, err
	}
	if s.FlowErr, err = sum(v2StatFlowErr); err != nil {
		return s, err
	}
	return s, nil
}

// ReadV2FlowsPinned enumerates all live tracked flows and autonomous verdicts from v2_flow_map.
func ReadV2FlowsPinned(pinDir string) ([]V2FlowEntry, error) {
	fm, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2FlowMap), nil)
	if err != nil {
		return nil, fmt.Errorf("open pinned v2_flow_map: %w", err)
	}
	defer fm.Close()

	var out []V2FlowEntry
	var key uint32
	var val xdpv2V2FlowState
	iter := fm.Iterate()
	for iter.Next(&key, &val) {
		var ipBytes [4]byte
		binary.NativeEndian.PutUint32(ipBytes[:], key)
		verdict := "ALLOW"
		if val.Verdict == 1 {
			verdict = "DROP"
		}
		predName := "unknown"
		if int(val.LastPred) < len(nn.V2ClassNames) {
			predName = nn.V2ClassNames[val.LastPred]
		}
		out = append(out, V2FlowEntry{
			SrcIP:       net.IP(ipBytes[:]).String(),
			Packets:     val.PktCount,
			Bytes:       val.ByteCount,
			EwmaIATUs:   val.EwmaIatUs,
			EwmaLen:     val.EwmaLen,
			PortChanges: val.PortChanges,
			Verdict:     verdict,
			LastPred:    val.LastPred,
			PredName:    predName,
			LastConf:    val.LastConf,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}
	return out, nil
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

func WatchV2Events(ctx context.Context, pinDir string, handler func(V2Event) bool) error {
	rbMap, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpv2MapV2EventsRb), nil)
	if err != nil {
		return fmt.Errorf("open pinned v2_events_rb: %w", err)
	}
	defer rbMap.Close()

	rd, err := ringbuf.NewReader(rbMap)
	if err != nil {
		return err
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ev, err := DecodeV2Event(rec.RawSample)
		if err != nil {
			continue
		}
		if !handler(ev) {
			return nil
		}
	}
}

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

// WatchSwarmEvents consumes binary swarm dispatch records from the live v2_swarm_rb ring buffer.
func (r *V2Runner) WatchSwarmEvents(ctx context.Context, handler func(SwarmEvent) bool) error {
	return watchSwarmMap(ctx, r.objs.V2SwarmRb, handler)
}

// FwdFallbackEvent carries a complete 272-byte v2_msg handed off by XDP on cold-ARP NO_NEIGH.
type FwdFallbackEvent struct {
	DstIP   net.IP
	DstPort uint16
	Hop     uint8
	FibRC   uint8
	Frame   []byte
}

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

// WatchFwdFallbacks consumes cold-neighbor fallback packets from v2_fwd_rb so swarm-node
// can transmit them via a normal Linux UDP socket (resolving ARP with zero packet drops).
func (r *V2Runner) WatchFwdFallbacks(ctx context.Context, handler func(FwdFallbackEvent) bool) error {
	rd, err := ringbuf.NewReader(r.objs.V2FwdRb)
	if err != nil {
		return err
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ev, err := DecodeFwdFallback(rec.RawSample)
		if err != nil {
			continue
		}
		if !handler(ev) {
			return nil
		}
	}
}

func watchSwarmMap(ctx context.Context, rbMap *ebpf.Map, handler func(SwarmEvent) bool) error {
	rd, err := ringbuf.NewReader(rbMap)
	if err != nil {
		return err
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ev, err := DecodeSwarmEvent(rec.RawSample)
		if err != nil {
			continue
		}
		if !handler(ev) {
			return nil
		}
	}
}

func pinV2Maps(m xdpv2Maps, pinDir string) error {
	if err := os.MkdirAll(pinDir, 0o755); err != nil {
		return err
	}
	entries := map[string]*ebpf.Map{
		xdpv2MapV2ModelMap:     m.V2ModelMap,
		xdpv2MapV2CtrlMap:      m.V2CtrlMap,
		xdpv2MapV2RuntimeMap:   m.V2RuntimeMap,
		xdpv2MapV2LutMap:       m.V2LutMap,
		xdpv2MapV2FlowMap:      m.V2FlowMap,
		xdpv2MapV2StatsMap:     m.V2StatsMap,
		xdpv2MapV2EventsRb:     m.V2EventsRb,
		xdpv2MapV2SwarmRb:      m.V2SwarmRb,
		xdpv2MapV2FwdRb:        m.V2FwdRb,
		xdpv2MapV2Plugins:      m.V2Plugins,
		xdpv2MapV2PluginCfgMap: m.V2PluginCfgMap,
		xdpv2MapV2PeerMap:      m.V2PeerMap,
	}
	for name, bm := range entries {
		p := filepath.Join(pinDir, name)
		_ = os.Remove(p)
		if err := bm.Pin(p); err != nil {
			unpinV2Maps(pinDir)
			return fmt.Errorf("pin %s: %w", p, err)
		}
	}
	return nil
}

func unpinV2Maps(pinDir string) {
	for _, name := range []string{
		xdpv2MapV2ModelMap,
		xdpv2MapV2CtrlMap,
		xdpv2MapV2RuntimeMap,
		xdpv2MapV2LutMap,
		xdpv2MapV2FlowMap,
		xdpv2MapV2StatsMap,
		xdpv2MapV2EventsRb,
		xdpv2MapV2SwarmRb,
		xdpv2MapV2FwdRb,
		xdpv2MapV2Plugins,
		xdpv2MapV2PluginCfgMap,
		xdpv2MapV2PeerMap,
	} {
		_ = os.Remove(filepath.Join(pinDir, name))
	}
	_ = os.Remove(pinDir)
}

// VerifyV2All audits CO-RE BTF sections and kernel verifier proof stats for all 4 v2 programs.
func VerifyV2All() (VerifyReport, error) {
	ef, err := elf.NewFile(bytes.NewReader(_Xdpv2Bytes))
	if err != nil {
		return VerifyReport{}, fmt.Errorf("parse xdpv2 ELF: %w", err)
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
		return rep, fmt.Errorf("v2 missing CO-RE BTF metadata")
	}

	spec, err := loadXdpv2()
	if err != nil {
		return rep, err
	}

	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	sort.Strings(names)

	var coll *ebpf.Collection
	if hasBPFVerifyCap() {
		if err := rlimit.RemoveMemlock(); err != nil {
			return rep, err
		}
		coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel: ebpf.LogLevelStats,
			},
		})
		if err != nil {
			return rep, fmt.Errorf("kernel verifier rejected xdpv2: %+v", err)
		}
		defer coll.Close()
	}

	for _, name := range names {
		ps := spec.Programs[name]
		pr := ProgVerifyReport{
			Name:          name,
			BytecodeInsns: len(ps.Instructions),
			FloatOps:      0,
		}
		if coll != nil {
			log := coll.Programs[name].VerifierLog
			pr.VerifiedInKernel = true
			pr.ProcessedInsns = parseMatchInt(reProcessed, log)
			pr.StackDepthBytes = parseMatchInt(reStack, log)
			pr.MaxStatesPerInsn = parseMatchInt(reMaxStates, log)
			pr.TotalStates = parseMatchInt(reTotalState, log)
			pr.PeakStates = parseMatchInt(rePeakState, log)
			for _, line := range splitLines(log) {
				if reProcessed.MatchString(line) {
					pr.VerifierStatsLine = line
					break
				}
			}
			if pr.StackDepthBytes > 512 {
				return rep, fmt.Errorf("v2 program %s stack %d > 512", name, pr.StackDepthBytes)
			}
			if pr.ProcessedInsns <= 0 || pr.ProcessedInsns >= 1_000_000 {
				return rep, fmt.Errorf("v2 program %s processed insns out of bounds: %d", name, pr.ProcessedInsns)
			}
		}
		rep.Programs = append(rep.Programs, pr)
	}
	return rep, nil
}
