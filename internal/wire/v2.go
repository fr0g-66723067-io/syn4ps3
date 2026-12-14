package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	V2Magic       uint32 = 0x53594E35 // "SYN5"
	V2Version     uint8  = 2
	V2DefaultPort uint16 = 9998

	V2InDim     = 64
	V2OutDim    = 8
	V2MaxBatch  = 4
	V2MaxModels = 8
	V2BodyLen   = 256
	V2FrameSize = 272

	V2OpInfer         uint8 = 0x01
	V2OpBatchInfer    uint8 = 0x02
	V2OpPolicyEnforce uint8 = 0x03
	V2OpFlowInfer     uint8 = 0x04
	V2OpPing          uint8 = 0x05
	V2OpStats         uint8 = 0x06
	V2OpWeightDelta   uint8 = 0x07
	V2OpPolicySet     uint8 = 0x08
	V2OpFlowReset     uint8 = 0x09
	V2OpRespBit       uint8 = 0x80
)

var (
	ErrV2FrameLen = errors.New("wire: v2 frame length must be exactly 272 bytes")
	ErrV2Magic    = errors.New("wire: invalid v2 magic/version")
)

// V2Frame matches bpf/v2_core.h struct v2_msg (272 bytes packed).
type V2Frame struct {
	Magic    uint32
	Version  uint8
	Opcode   uint8
	ModelID  uint8
	BatchLen uint8
	Seq      uint32
	Ack      uint32
	Body     [V2BodyLen]byte
}

// V2InferItem is one decoded 16-byte result slot from OP_INFER / OP_BATCH_INFER / OP_FLOW_INFER.
type V2InferItem struct {
	Logits     [V2OutDim]int8
	PredClass  uint8
	Confidence uint8 // 0..255 (255 = 100%)
	ActiveSlot uint8
	ModelID    uint8
}

// V2FlowSummary decodes the live per-flow telemetry returned in OP_FLOW_INFER body[16..43].
type V2FlowSummary struct {
	Packets     uint64
	Bytes       uint64
	EwmaIATUs   uint32
	EwmaLen     uint32
	PortChanges uint32
}

// V2StatsPayload decodes the in-band kernel counter snapshot returned by OP_STATS.
type V2StatsPayload struct {
	RxValid      uint64
	TxOK         uint64
	PolicyDrop   uint64
	TailCalls    uint64
	WeightUpdate uint64
	FlowPackets  uint64
	RingEmit     uint64
	InlineAllow  uint64
	InlineDrop   uint64
}

func (f V2Frame) MarshalBinary() []byte {
	buf := make([]byte, V2FrameSize)
	binary.BigEndian.PutUint32(buf[0:4], f.Magic)
	buf[4] = f.Version
	buf[5] = f.Opcode
	buf[6] = f.ModelID
	buf[7] = f.BatchLen
	binary.BigEndian.PutUint32(buf[8:12], f.Seq)
	binary.BigEndian.PutUint32(buf[12:16], f.Ack)
	copy(buf[16:], f.Body[:])
	return buf
}

func UnmarshalV2(data []byte) (V2Frame, error) {
	if len(data) != V2FrameSize {
		return V2Frame{}, fmt.Errorf("%w: got %d", ErrV2FrameLen, len(data))
	}
	var f V2Frame
	f.Magic = binary.BigEndian.Uint32(data[0:4])
	f.Version = data[4]
	if f.Magic != V2Magic || f.Version != V2Version {
		return V2Frame{}, fmt.Errorf("%w: magic=0x%08x version=%d", ErrV2Magic, f.Magic, f.Version)
	}
	f.Opcode = data[5]
	f.ModelID = data[6]
	f.BatchLen = data[7]
	f.Seq = binary.BigEndian.Uint32(data[8:12])
	f.Ack = binary.BigEndian.Uint32(data[12:16])
	copy(f.Body[:], data[16:])
	return f, nil
}

func NewV2Infer(seq uint32, modelID uint8, input [V2InDim]int8) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpInfer,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: 1,
		Seq:      seq,
	}
	for i := 0; i < V2InDim; i++ {
		f.Body[i] = byte(input[i])
	}
	return f
}

// NewV2BatchInfer constructs an OP_BATCH_INFER frame for up to V2MaxBatch (4) inputs.
// If inputs is empty, a single zero-filled input vector is encoded without panicking.
func NewV2BatchInfer(seq uint32, modelID uint8, inputs [][V2InDim]int8) V2Frame {
	n := len(inputs)
	if n > V2MaxBatch {
		n = V2MaxBatch
	}
	batchLen := n
	if batchLen < 1 {
		batchLen = 1
	}
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpBatchInfer,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: uint8(batchLen),
		Seq:      seq,
	}
	for b := 0; b < n; b++ {
		for i := 0; i < V2InDim; i++ {
			f.Body[b*V2InDim+i] = byte(inputs[b][i])
		}
	}
	return f
}

func NewV2PolicyEnforce(seq uint32, modelID uint8, input [V2InDim]int8) V2Frame {
	f := NewV2Infer(seq, modelID, input)
	f.Opcode = V2OpPolicyEnforce
	return f
}

func NewV2FlowInfer(seq uint32, modelID uint8, targetIP net.IP) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpFlowInfer,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: 1,
		Seq:      seq,
	}
	if targetIP != nil {
		if ip4 := targetIP.To4(); ip4 != nil {
			copy(f.Body[0:4], ip4)
		} else if ip16 := targetIP.To16(); ip16 != nil {
			f.Body[4] = 6
			copy(f.Body[5:21], ip16)
		}
	}
	return f
}

func NewV2Ping(seq uint32, modelID uint8) V2Frame {
	return V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpPing,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: 1,
		Seq:      seq,
	}
}

func NewV2Stats(seq uint32, modelID uint8) V2Frame {
	return V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpStats,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: 1,
		Seq:      seq,
	}
}

func NewV2WeightDelta(seq uint32, modelID uint8, k0, k1 uint64, updateSeq uint32, neuron uint8, dw3 [16]int8, db3 int32) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpWeightDelta,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: 1,
		Seq:      seq,
	}
	binary.BigEndian.PutUint32(f.Body[8:12], updateSeq)
	f.Body[12] = neuron & (V2OutDim - 1)
	for j := 0; j < 16; j++ {
		f.Body[13+j] = byte(dw3[j])
	}
	binary.BigEndian.PutUint32(f.Body[29:33], uint32(db3))
	SignV2Control(k0, k1, &f)
	return f
}

func NewV2PolicySet(seq uint32, modelID uint8, k0, k1 uint64, updateSeq, policyMask uint32, inlineEnforce bool, evalStride, confThreshold, inlineModelID uint8) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpPolicySet,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: 1,
		Seq:      seq,
	}
	binary.BigEndian.PutUint32(f.Body[8:12], updateSeq)
	binary.BigEndian.PutUint32(f.Body[12:16], policyMask)
	if inlineEnforce {
		f.Body[16] = 1
	}
	f.Body[17] = evalStride
	f.Body[18] = confThreshold
	f.Body[19] = inlineModelID & (V2MaxModels - 1)
	SignV2Control(k0, k1, &f)
	return f
}

func NewV2FlowReset(seq uint32, modelID uint8, k0, k1 uint64, updateSeq uint32, targetIP net.IP) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpFlowReset,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: 1,
		Seq:      seq,
	}
	binary.BigEndian.PutUint32(f.Body[8:12], updateSeq)
	if targetIP != nil {
		if ip4 := targetIP.To4(); ip4 != nil {
			copy(f.Body[12:16], ip4)
		} else if ip16 := targetIP.To16(); ip16 != nil {
			f.Body[16] = 6
			copy(f.Body[17:33], ip16)
		}
	}
	SignV2Control(k0, k1, &f)
	return f
}

// DecodeInferResults decodes up to V2MaxBatch 16-byte inference result slots from f.Body.
// PredClass and ModelID are clamped to valid bounds so callers cannot panic indexing class/model tables.
func (f V2Frame) DecodeInferResults() []V2InferItem {
	n := int(f.BatchLen)
	if n < 1 {
		n = 1
	} else if n > V2MaxBatch {
		n = V2MaxBatch
	}
	items := make([]V2InferItem, n)
	for i := 0; i < n; i++ {
		off := i * 16
		var item V2InferItem
		for o := 0; o < V2OutDim; o++ {
			item.Logits[o] = int8(f.Body[off+o])
		}
		pred := f.Body[off+8]
		if pred >= V2OutDim {
			pred = pred & (V2OutDim - 1)
		}
		item.PredClass = pred
		item.Confidence = f.Body[off+9]
		item.ActiveSlot = f.Body[off+10] & 1
		item.ModelID = f.Body[off+11] & (V2MaxModels - 1)
		items[i] = item
	}
	return items
}

func (f V2Frame) DecodeFlowSummary() V2FlowSummary {
	return V2FlowSummary{
		Packets:     binary.BigEndian.Uint64(f.Body[16:24]),
		Bytes:       binary.BigEndian.Uint64(f.Body[24:32]),
		EwmaIATUs:   binary.BigEndian.Uint32(f.Body[32:36]),
		EwmaLen:     binary.BigEndian.Uint32(f.Body[36:40]),
		PortChanges: binary.BigEndian.Uint32(f.Body[40:44]),
	}
}

func (f V2Frame) DecodePing() (ktimeNS uint64, activeSlot uint8, maxModels uint8) {
	return binary.BigEndian.Uint64(f.Body[0:8]), f.Body[8], f.Body[9]
}

func (f V2Frame) DecodeStats() V2StatsPayload {
	return V2StatsPayload{
		RxValid:      binary.BigEndian.Uint64(f.Body[0:8]),
		TxOK:         binary.BigEndian.Uint64(f.Body[8:16]),
		PolicyDrop:   binary.BigEndian.Uint64(f.Body[16:24]),
		TailCalls:    binary.BigEndian.Uint64(f.Body[24:32]),
		WeightUpdate: binary.BigEndian.Uint64(f.Body[32:40]),
		FlowPackets:  binary.BigEndian.Uint64(f.Body[40:48]),
		RingEmit:     binary.BigEndian.Uint64(f.Body[48:56]),
		InlineAllow:  binary.BigEndian.Uint64(f.Body[56:64]),
		InlineDrop:   binary.BigEndian.Uint64(f.Body[64:72]),
	}
}
