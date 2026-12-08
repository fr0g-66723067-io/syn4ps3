package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	Magic       uint32 = 0x53594E34 // "SYN4"
	DefaultPort uint16 = 9999

	FlagReq        uint8 = 0x01
	FlagResp       uint8 = 0x02
	FlagStage2     uint8 = 0x04
	FlagStage2Resp uint8 = 0x08

	PayloadLen = 16
	OutputLen  = 4
	FrameSize  = 29
)

var (
	ErrShortFrame   = errors.New("wire: frame length must be exactly 29 bytes")
	ErrInvalidMagic = errors.New("wire: invalid magic header")
)

// Frame matches bpf/xdp_nn.c struct syn_msg (__attribute__((packed)), 29 bytes).
type Frame struct {
	Magic   uint32
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Payload [PayloadLen]int8
}

// MarshalBinary encodes the Frame into the exact 29-byte packed wire format.
func (f Frame) MarshalBinary() []byte {
	buf := make([]byte, FrameSize)
	binary.BigEndian.PutUint32(buf[0:4], f.Magic)
	binary.BigEndian.PutUint32(buf[4:8], f.Seq)
	binary.BigEndian.PutUint32(buf[8:12], f.Ack)
	buf[12] = f.Flags
	for i := 0; i < PayloadLen; i++ {
		buf[13+i] = byte(f.Payload[i])
	}
	return buf
}

// UnmarshalBinary decodes a 29-byte packed wire buffer into a Frame.
func UnmarshalBinary(data []byte) (Frame, error) {
	if len(data) != FrameSize {
		return Frame{}, fmt.Errorf("%w: got %d", ErrShortFrame, len(data))
	}
	var f Frame
	f.Magic = binary.BigEndian.Uint32(data[0:4])
	if f.Magic != Magic {
		return Frame{}, fmt.Errorf("%w: 0x%08x", ErrInvalidMagic, f.Magic)
	}
	f.Seq = binary.BigEndian.Uint32(data[4:8])
	f.Ack = binary.BigEndian.Uint32(data[8:12])
	f.Flags = data[12]
	for i := 0; i < PayloadLen; i++ {
		f.Payload[i] = int8(data[13+i])
	}
	return f, nil
}

// NewRequest builds a request frame with Magic, Seq, FlagReq, and 16-byte input payload.
func NewRequest(seq uint32, input [PayloadLen]int8) Frame {
	return Frame{
		Magic:   Magic,
		Seq:     seq,
		Ack:     0,
		Flags:   FlagReq,
		Payload: input,
	}
}

// Result extracts the 4-byte fixed-point inference output from a response frame.
func (f Frame) Result() [OutputLen]int8 {
	var out [OutputLen]int8
	for i := 0; i < OutputLen; i++ {
		out[i] = f.Payload[i]
	}
	return out
}
