package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	V2OpSwarmIntent  uint8 = 0x0A
	V2OpPluginExec   uint8 = 0x0B
	V2OpSwarmForward uint8 = 0x0C

	SwarmOperandOffset = 80
	SwarmOperandMax    = 176
	V2MaxPlugins       = 8
	V2MaxPeers         = 8
	V2PluginNotLoaded  = 0xFE

	// Subops on SwarmActNetPolicy (class 6) for dynamic eBPF module lifecycle, adaptation & blob sync
	SwarmSubopStats           uint8 = 0
	SwarmSubopPluginLoad      uint8 = 2
	SwarmSubopPluginUnload    uint8 = 3
	SwarmSubopPluginTelemetry uint8 = 4
	SwarmSubopAdaptTrigger    uint8 = 5
	SwarmSubopBlobSync        uint8 = 6

	// Subops on SwarmActKVState (class 7) for replicated binary KV & distributed quorum locking
	SwarmSubopKVGet       uint8 = 0
	SwarmSubopKVPut       uint8 = 1
	SwarmSubopKVDel       uint8 = 2
	SwarmSubopLockAcquire uint8 = 3
	SwarmSubopLockRelease uint8 = 4
	SwarmSubopLockStatus  uint8 = 5
	SwarmSubopKVDigest    uint8 = 6

	SwarmResultMagic uint32 = 0x53575231 // "SWR1"
	SwarmResultSize         = 264        // 256B payload + 8B SipHash-2-4 MAC

	SwarmStatusOK       uint8 = 0
	SwarmStatusSandbox  uint8 = 1
	SwarmStatusNotFound uint8 = 2
	SwarmStatusIO       uint8 = 3
	SwarmStatusInvalid  uint8 = 4
	SwarmStatusBusy     uint8 = 5
)

var (
	ErrSwarmResultLen     = errors.New("wire: swarm result must be 264 bytes")
	ErrSwarmResultMagic   = errors.New("wire: invalid swarm result magic")
	ErrSwarmResultMAC     = errors.New("wire: invalid swarm result SipHash-2-4 MAC")
	ErrSwarmResultDataLen = errors.New("wire: swarm result data_len exceeds 176 bytes")
)

// SwarmResult is the SipHash-2-4 authenticated 264-byte binary result frame returned
// by a worker node actuator back to the coordinator (zero text/JSON on the wire).
type SwarmResult struct {
	TaskSeq    uint32
	Action     uint8
	Status     uint8
	Confidence uint8
	DataLen    uint8
	ExecUS     uint32
	StateVec   [V2InDim]int8
	Data       [SwarmOperandMax]byte
	MAC        uint64
}

// NewV2SwarmIntent constructs a full-frame (256B) SipHash-2-4 authenticated OP_SWARM_INTENT
// frame carrying a 64-byte int8 latent vector (body[16..79]) and up to 176 bytes of operand.
func NewV2SwarmIntent(seq uint32, modelID uint8, k0, k1 uint64, taskSeq uint32, replyPort uint16, subop uint8, latent [V2InDim]int8, operand []byte) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpSwarmIntent,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: subop,
		Seq:      seq,
	}
	opLen := len(operand)
	if opLen > SwarmOperandMax {
		opLen = SwarmOperandMax
	}
	binary.BigEndian.PutUint32(f.Body[8:12], taskSeq)
	binary.BigEndian.PutUint16(f.Body[12:14], uint16(opLen))
	binary.BigEndian.PutUint16(f.Body[14:16], replyPort)
	for i := 0; i < V2InDim; i++ {
		f.Body[16+i] = byte(latent[i])
	}
	copy(f.Body[SwarmOperandOffset:SwarmOperandOffset+opLen], operand[:opLen])
	SignV2Control(k0, k1, &f)
	return f
}

// NewV2PluginExec builds a SipHash-2-4 authenticated OP_PLUGIN_EXEC frame targeting
// dynamic eBPF tail-call plugin slot (0..7) with up to 176 bytes of binary payload.
func NewV2PluginExec(seq uint32, modelID uint8, k0, k1 uint64, taskSeq uint32, slot uint8, payload []byte) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpPluginExec,
		ModelID:  modelID & (V2MaxModels - 1),
		BatchLen: slot & (V2MaxPlugins - 1),
		Seq:      seq,
	}
	pLen := len(payload)
	if pLen > SwarmOperandMax {
		pLen = SwarmOperandMax
	}
	binary.BigEndian.PutUint32(f.Body[8:12], taskSeq)
	binary.BigEndian.PutUint16(f.Body[12:14], uint16(pLen))
	copy(f.Body[SwarmOperandOffset:SwarmOperandOffset+pLen], payload[:pLen])
	SignV2Control(k0, k1, &f)
	return f
}

// NewV2SwarmForward constructs a full-frame SipHash-2-4 authenticated OP_SWARM_FORWARD frame
// that executes Node 1's 3-layer MLP in XDP and zero-copy forwards the resulting 64-D neural
// tensor straight into peerSlot's XDP hook (dstModelID) without crossing userspace.
func NewV2SwarmForward(seq uint32, srcModelID uint8, k0, k1 uint64, taskSeq uint32, peerSlot, dstModelID uint8, latent [V2InDim]int8) V2Frame {
	f := V2Frame{
		Magic:    V2Magic,
		Version:  V2Version,
		Opcode:   V2OpSwarmForward,
		ModelID:  srcModelID & (V2MaxModels - 1),
		BatchLen: peerSlot & (V2MaxPeers - 1),
		Seq:      seq,
	}
	binary.BigEndian.PutUint32(f.Body[8:12], taskSeq)
	f.Body[12] = dstModelID & (V2MaxModels - 1)
	for i := 0; i < V2InDim; i++ {
		f.Body[16+i] = byte(latent[i])
	}
	SignV2Control(k0, k1, &f)
	return f
}

// DecodeSwarmIntentAck decodes the immediate XDP_TX neural-routing acknowledgement.
func (f V2Frame) DecodeSwarmIntentAck() (item V2InferItem, dispatched bool, rejectedLowConf bool) {
	items := f.DecodeInferResults()
	return items[0], f.Body[12] == 1, f.Body[13] == 1
}

// EncodeBinaryOperand packs [keyLen(1B), key..., valLen(1B), val...] into <=176 bytes.
func EncodeBinaryOperand(key, val []byte) ([]byte, error) {
	if len(key) > 120 {
		return nil, fmt.Errorf("operand key too long: %d > 120", len(key))
	}
	if 2+len(key)+len(val) > SwarmOperandMax {
		return nil, fmt.Errorf("operand total %d exceeds max %d", 2+len(key)+len(val), SwarmOperandMax)
	}
	out := make([]byte, 2+len(key)+len(val))
	out[0] = byte(len(key))
	copy(out[1:1+len(key)], key)
	out[1+len(key)] = byte(len(val))
	copy(out[2+len(key):], val)
	return out, nil
}

// DecodeBinaryOperand unpacks [keyLen(1B), key..., valLen(1B), val...] and rejects trailing bytes.
func DecodeBinaryOperand(buf []byte) (key, val []byte, err error) {
	if len(buf) == 0 {
		return nil, nil, nil
	}
	if len(buf) < 2 {
		return nil, nil, fmt.Errorf("truncated binary operand (%d bytes)", len(buf))
	}
	kLen := int(buf[0])
	if 2+kLen > len(buf) {
		return nil, nil, fmt.Errorf("invalid operand key length %d in %d bytes", kLen, len(buf))
	}
	key = append([]byte(nil), buf[1:1+kLen]...)
	vLen := int(buf[1+kLen])
	if 2+kLen+vLen != len(buf) {
		return nil, nil, fmt.Errorf("invalid operand val length %d in %d bytes (expected %d)", vLen, len(buf), 2+kLen+vLen)
	}
	val = append([]byte(nil), buf[2+kLen:2+kLen+vLen]...)
	return key, val, nil
}

func (r SwarmResult) marshalUnsigned() []byte {
	buf := make([]byte, SwarmResultSize)
	binary.BigEndian.PutUint32(buf[0:4], SwarmResultMagic)
	binary.BigEndian.PutUint32(buf[4:8], r.TaskSeq)
	buf[8] = r.Action
	buf[9] = r.Status
	buf[10] = r.Confidence
	dLen := r.DataLen
	if int(dLen) > SwarmOperandMax {
		dLen = SwarmOperandMax
	}
	buf[11] = dLen
	binary.BigEndian.PutUint32(buf[12:16], r.ExecUS)
	for i := 0; i < V2InDim; i++ {
		buf[16+i] = byte(r.StateVec[i])
	}
	copy(buf[80:256], r.Data[:])
	return buf
}

// MarshalSigned encodes the 264-byte SwarmResult with a domain-separated 64-bit SipHash-2-4 MAC in [256..263].
func (r SwarmResult) MarshalSigned(k0, k1 uint64) []byte {
	buf := r.marshalUnsigned()
	mac := SipHash24Domain(k0, k1, DomainSWR1, buf[:256])
	binary.BigEndian.PutUint64(buf[256:264], mac)
	return buf
}

// UnmarshalSwarmResultVerified decodes and cryptographically verifies a 264-byte SwarmResult.
func UnmarshalSwarmResultVerified(buf []byte, k0, k1 uint64) (SwarmResult, error) {
	if k0 == 0 && k1 == 0 {
		return SwarmResult{}, ErrZeroAuthKey
	}
	if len(buf) != SwarmResultSize {
		return SwarmResult{}, fmt.Errorf("%w: got %d", ErrSwarmResultLen, len(buf))
	}
	magic := binary.BigEndian.Uint32(buf[0:4])
	if magic != SwarmResultMagic {
		return SwarmResult{}, fmt.Errorf("%w: 0x%08x", ErrSwarmResultMagic, magic)
	}
	provided := binary.BigEndian.Uint64(buf[256:264])
	expected := SipHash24Domain(k0, k1, DomainSWR1, buf[:256])
	if !EqualMAC64(provided, expected) {
		return SwarmResult{}, ErrSwarmResultMAC
	}
	if int(buf[11]) > SwarmOperandMax {
		return SwarmResult{}, fmt.Errorf("%w: got %d", ErrSwarmResultDataLen, buf[11])
	}
	var r SwarmResult
	r.TaskSeq = binary.BigEndian.Uint32(buf[4:8])
	r.Action = buf[8]
	r.Status = buf[9]
	r.Confidence = buf[10]
	r.DataLen = buf[11]
	r.ExecUS = binary.BigEndian.Uint32(buf[12:16])
	for i := 0; i < V2InDim; i++ {
		r.StateVec[i] = int8(buf[16+i])
	}
	copy(r.Data[:], buf[80:256])
	r.MAC = provided
	return r, nil
}
