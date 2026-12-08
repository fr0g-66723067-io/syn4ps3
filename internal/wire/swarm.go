package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	V2OpSwarmIntent uint8 = 0x0A

	SwarmOperandOffset = 80
	SwarmOperandMax    = 176

	SwarmResultMagic uint32 = 0x53575231 // "SWR1"
	SwarmResultSize         = 256

	SwarmStatusOK       uint8 = 0
	SwarmStatusSandbox  uint8 = 1
	SwarmStatusNotFound uint8 = 2
	SwarmStatusIO       uint8 = 3
	SwarmStatusInvalid  uint8 = 4
)

var (
	ErrSwarmResultLen   = errors.New("wire: swarm result must be 256 bytes")
	ErrSwarmResultMagic = errors.New("wire: invalid swarm result magic")
)

// SwarmResult is the pure binary 256-byte result frame returned by a worker node actuator
// back to the coordinator (zero JSON/text on the node-to-node wire).
type SwarmResult struct {
	TaskSeq    uint32
	Action     uint8
	Status     uint8
	Confidence uint8
	DataLen    uint8
	ExecUS     uint32
	StateVec   [V2InDim]int8
	Data       [SwarmOperandMax]byte
}

// NewV2SwarmIntent constructs a SipHash-2-4 authenticated OP_SWARM_INTENT frame carrying
// a 64-byte int8 latent vector (body[16..79]) and up to 176 bytes of binary operand (body[80..255]).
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

// DecodeSwarmIntentAck decodes the immediate XDP_TX neural-routing acknowledgement.
func (f V2Frame) DecodeSwarmIntentAck() (item V2InferItem, dispatched bool, rejectedLowConf bool) {
	items := f.DecodeInferResults()
	return items[0], f.Body[12] == 1, f.Body[13] == 1
}

// EncodeBinaryOperand packs a compact binary (key/path, value/data) pair into <=176 bytes:
// [keyLen(1B), key..., valLen(1B), val...].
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

// DecodeBinaryOperand unpacks [keyLen(1B), key..., valLen(1B), val...].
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
	if 2+kLen+vLen > len(buf) {
		return nil, nil, fmt.Errorf("invalid operand val length %d in %d bytes", vLen, len(buf))
	}
	val = append([]byte(nil), buf[2+kLen:2+kLen+vLen]...)
	return key, val, nil
}

func (r SwarmResult) MarshalBinary() []byte {
	buf := make([]byte, SwarmResultSize)
	binary.BigEndian.PutUint32(buf[0:4], SwarmResultMagic)
	binary.BigEndian.PutUint32(buf[4:8], r.TaskSeq)
	buf[8] = r.Action
	buf[9] = r.Status
	buf[10] = r.Confidence
	buf[11] = r.DataLen
	binary.BigEndian.PutUint32(buf[12:16], r.ExecUS)
	for i := 0; i < V2InDim; i++ {
		buf[16+i] = byte(r.StateVec[i])
	}
	copy(buf[80:], r.Data[:])
	return buf
}

func UnmarshalSwarmResult(buf []byte) (SwarmResult, error) {
	if len(buf) != SwarmResultSize {
		return SwarmResult{}, fmt.Errorf("%w: got %d", ErrSwarmResultLen, len(buf))
	}
	magic := binary.BigEndian.Uint32(buf[0:4])
	if magic != SwarmResultMagic {
		return SwarmResult{}, fmt.Errorf("%w: 0x%08x", ErrSwarmResultMagic, magic)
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
	copy(r.Data[:], buf[80:])
	return r, nil
}
