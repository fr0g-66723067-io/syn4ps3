package wire

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
)

const (
	// InsecureDevSipHashKeyHex is a deterministic 128-bit SipHash-2-4 test vector
	// permitted ONLY in local tests or when --insecure-dev-key is explicitly set.
	InsecureDevSipHashKeyHex = "000102030405060708090a0b0c0d0e0f"

	// DefaultSipHashKeyHex is retained as an alias for tests; production CLI commands
	// refuse to use it unless --insecure-dev-key is passed.
	DefaultSipHashKeyHex = InsecureDevSipHashKeyHex

	// Domain separation tags matching bpf/v2_core.h V2_DOMAIN_* constants.
	DomainMagic uint64 = 0x53594E3500000000
	DomainCtrl  uint8  = 0x01
	DomainReply uint8  = 0x02
	DomainFwd   uint8  = 0x03
	DomainSWR1  uint8  = 0x04
	DomainSYNK  uint8  = 0x05
)

// ErrZeroAuthKey is returned when an all-zero 128-bit SipHash key is supplied.
var ErrZeroAuthKey = errors.New("wire: all-zero 128-bit auth key is rejected")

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
// matching bpf/v2_core.h bit-for-bit.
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

// SipHash24Domain computes domain-separated SipHash-2-4 by prepending an 8-byte
// domain block (LE64(DomainMagic | domain)), matching bpf/v2_core.h v2_sip_init_domain.
func SipHash24Domain(k0, k1 uint64, domain uint8, msg []byte) uint64 {
	buf := make([]byte, 8+len(msg))
	binary.LittleEndian.PutUint64(buf[0:8], DomainMagic|uint64(domain))
	copy(buf[8:], msg)
	return SipHash24(k0, k1, buf)
}

// EqualMAC64 compares two 64-bit MAC tags in constant time.
func EqualMAC64(a, b uint64) bool {
	var ab, bb [8]byte
	binary.BigEndian.PutUint64(ab[:], a)
	binary.BigEndian.PutUint64(bb[:], b)
	return subtle.ConstantTimeCompare(ab[:], bb[:]) == 1
}

// SignV2Control writes the domain-separated full-frame SipHash-2-4 MAC into f.Body[0..7]
// covering (DomainCtrl, seq BE, opcode, model_id, batch_len, version, body[8..255]).
func SignV2Control(k0, k1 uint64, f *V2Frame) {
	if k0 == 0 && k1 == 0 {
		binary.BigEndian.PutUint64(f.Body[0:8], 0)
		return
	}
	var authBuf [256]byte
	binary.BigEndian.PutUint32(authBuf[0:4], f.Seq)
	authBuf[4] = f.Opcode
	authBuf[5] = f.ModelID
	authBuf[6] = f.BatchLen
	authBuf[7] = f.Version
	copy(authBuf[8:256], f.Body[8:256])
	tag := SipHash24Domain(k0, k1, DomainCtrl, authBuf[:])
	binary.BigEndian.PutUint64(f.Body[0:8], tag)
}

// VerifyV2ControlMAC verifies the domain-separated full-frame SipHash-2-4 MAC in f.Body[0..7]
// matching bpf/xdp_v2.c v2_verify_control_mac.
func VerifyV2ControlMAC(k0, k1 uint64, f V2Frame) bool {
	if k0 == 0 && k1 == 0 {
		return false
	}
	var authBuf [256]byte
	binary.BigEndian.PutUint32(authBuf[0:4], f.Seq)
	authBuf[4] = f.Opcode
	authBuf[5] = f.ModelID
	authBuf[6] = f.BatchLen
	authBuf[7] = f.Version
	copy(authBuf[8:256], f.Body[8:256])
	expected := SipHash24Domain(k0, k1, DomainCtrl, authBuf[:])
	provided := binary.BigEndian.Uint64(f.Body[0:8])
	return EqualMAC64(expected, provided)
}

// SignV2ReplyMAC32 computes and writes the domain-separated full-reply SipHash-2-4 MAC into
// f.Body[24..31], matching bpf/xdp_v2.c sign_reply_tx and VerifyV2ReplyMAC32.
func SignV2ReplyMAC32(k0, k1 uint64, f *V2Frame) {
	if k0 == 0 && k1 == 0 {
		binary.BigEndian.PutUint64(f.Body[24:32], 0)
		return
	}
	var authBuf [264]byte
	binary.BigEndian.PutUint32(authBuf[0:4], f.Seq)
	authBuf[4] = f.Opcode
	authBuf[5] = f.ModelID
	authBuf[6] = f.BatchLen
	authBuf[7] = f.Version
	binary.BigEndian.PutUint32(authBuf[8:12], f.Ack)
	binary.BigEndian.PutUint32(authBuf[12:16], f.Magic)
	copy(authBuf[16:40], f.Body[0:24])
	copy(authBuf[40:264], f.Body[32:256])
	tag := SipHash24Domain(k0, k1, DomainReply, authBuf[:])
	binary.BigEndian.PutUint64(f.Body[24:32], tag)
}

// VerifyV2ReplyMAC32 verifies the domain-separated full-reply SipHash-2-4 MAC written by
// XDP in f.Body[24..31] covering (DomainReply, hdr, ack, magic, body[0..23], body[32..255]).
func VerifyV2ReplyMAC32(k0, k1 uint64, f V2Frame) bool {
	if k0 == 0 && k1 == 0 {
		return false
	}
	var authBuf [264]byte
	binary.BigEndian.PutUint32(authBuf[0:4], f.Seq)
	authBuf[4] = f.Opcode
	authBuf[5] = f.ModelID
	authBuf[6] = f.BatchLen
	authBuf[7] = f.Version
	binary.BigEndian.PutUint32(authBuf[8:12], f.Ack)
	binary.BigEndian.PutUint32(authBuf[12:16], f.Magic)
	copy(authBuf[16:40], f.Body[0:24])
	copy(authBuf[40:264], f.Body[32:256])
	expected := SipHash24Domain(k0, k1, DomainReply, authBuf[:])
	provided := binary.BigEndian.Uint64(f.Body[24:32])
	return EqualMAC64(expected, provided)
}

// ComputeV2ForwardMAC computes the Hop-1 -> Hop-2 forwarding MAC matching bpf/xdp_v2.c v2_compute_fwd_mac.
func ComputeV2ForwardMAC(k0, k1 uint64, f V2Frame) uint64 {
	var authBuf [96]byte
	binary.BigEndian.PutUint32(authBuf[0:4], f.Seq)
	authBuf[4] = f.Opcode
	authBuf[5] = f.ModelID
	authBuf[6] = f.BatchLen
	authBuf[7] = f.Version
	copy(authBuf[8:92], f.Body[0:84])
	return SipHash24Domain(k0, k1, DomainFwd, authBuf[:])
}

// ParseHexKey128 decodes a 32-character hex string into little-endian (k0, k1) SipHash keys.
// Rejects an all-zero key.
func ParseHexKey128(hexKey string) (uint64, uint64, error) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid hex auth key: %w", err)
	}
	if len(raw) != 16 {
		return 0, 0, fmt.Errorf("auth key must be 16 bytes (32 hex chars), got %d bytes", len(raw))
	}
	k0 := binary.LittleEndian.Uint64(raw[0:8])
	k1 := binary.LittleEndian.Uint64(raw[8:16])
	if k0 == 0 && k1 == 0 {
		return 0, 0, ErrZeroAuthKey
	}
	return k0, k1, nil
}
