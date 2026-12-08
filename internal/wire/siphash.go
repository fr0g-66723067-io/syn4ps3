package wire

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
)

// DefaultSipHashKeyHex is a deterministic 128-bit development key for local test harnesses.
const DefaultSipHashKeyHex = "000102030405060708090a0b0c0d0e0f"

func sipRound(v0, v1, v2, v3 uint64) (uint64, uint64, uint64, uint64) {
	v0 += v1
	v1 = bits.RotateLeft64(v1, 13)
	v1 ^= v0
	v0 = bits.RotateLeft64(v0, 32)
	v2 += v3
	v3 = bits.RotateLeft64(v3, 16)
	v3 ^= v2
	v0 += v3
	v3 = bits.RotateLeft64(v3, 21)
	v3 ^= v0
	v2 += v1
	v1 = bits.RotateLeft64(v1, 17)
	v1 ^= v2
	v2 = bits.RotateLeft64(v2, 32)
	return v0, v1, v2, v3
}

// SipHash24 computes the standard 64-bit SipHash-2-4 keyed MAC (Aumasson & Bernstein),
// matching bpf/v2_core.h v2_siphash24_40 bit-for-bit.
func SipHash24(k0, k1 uint64, msg []byte) uint64 {
	v0 := uint64(0x736f6d6570736575) ^ k0
	v1 := uint64(0x646f72616e646f6d) ^ k1
	v2 := uint64(0x6c7967656e657261) ^ k0
	v3 := uint64(0x7465646279746573) ^ k1

	nBlocks := len(msg) / 8
	for i := 0; i < nBlocks; i++ {
		m := binary.LittleEndian.Uint64(msg[i*8 : i*8+8])
		v3 ^= m
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0 ^= m
	}

	b := uint64(len(msg)&0xff) << 56
	rem := msg[nBlocks*8:]
	for i, c := range rem {
		b |= uint64(c) << (8 * uint(i))
	}
	v3 ^= b
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0 ^= b

	v2 ^= 0xff
	for i := 0; i < 4; i++ {
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	}
	return v0 ^ v1 ^ v2 ^ v3
}

// SignV2Control writes the full-frame (256-byte) 64-bit SipHash-2-4 MAC into f.Body[0..7]
// covering (seq BE, opcode, model_id, batch_len, 0, body[8..255]) — zero unauthenticated bytes.
func SignV2Control(k0, k1 uint64, f *V2Frame) {
	var authBuf [256]byte
	binary.BigEndian.PutUint32(authBuf[0:4], f.Seq)
	authBuf[4] = f.Opcode
	authBuf[5] = f.ModelID
	authBuf[6] = f.BatchLen
	authBuf[7] = 0
	copy(authBuf[8:256], f.Body[8:256])
	tag := SipHash24(k0, k1, authBuf[:])
	binary.BigEndian.PutUint64(f.Body[0:8], tag)
}

// VerifyV2ReplyMAC32 verifies the 64-bit SipHash-2-4 MAC written by XDP in f.Body[24..31]
// over (seq BE, opcode, model_id, batch_len, 0, body[0..23]) for OP_SWARM_INTENT & OP_PLUGIN_EXEC replies.
func VerifyV2ReplyMAC32(k0, k1 uint64, f V2Frame) bool {
	if k0 == 0 && k1 == 0 {
		return false
	}
	var authBuf [32]byte
	binary.BigEndian.PutUint32(authBuf[0:4], f.Seq)
	authBuf[4] = f.Opcode
	authBuf[5] = f.ModelID
	authBuf[6] = f.BatchLen
	authBuf[7] = 0
	copy(authBuf[8:32], f.Body[0:24])
	expected := SipHash24(k0, k1, authBuf[:])
	provided := binary.BigEndian.Uint64(f.Body[24:32])
	return (expected ^ provided) == 0
}

// ParseHexKey128 decodes a 32-character hex string into little-endian (k0, k1) SipHash keys.
func ParseHexKey128(hexKey string) (uint64, uint64, error) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid hex auth key: %w", err)
	}
	if len(raw) != 16 {
		return 0, 0, fmt.Errorf("auth key must be 16 bytes (32 hex chars), got %d bytes", len(raw))
	}
	return binary.LittleEndian.Uint64(raw[0:8]), binary.LittleEndian.Uint64(raw[8:16]), nil
}
