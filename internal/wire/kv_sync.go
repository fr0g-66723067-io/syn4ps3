package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	KVSyncMagic   uint32 = 0x53594E4B // "SYNK"
	KVSyncVersion uint8  = 1
	KVSyncPort           = 9997

	KVSyncHeaderLen = 48
	KVSyncMACLen    = 8
	KVSyncMaxKey    = 64
	KVSyncMaxVal    = 176

	KVSyncOpPut         uint8 = 1 // Replicated LWW KV set
	KVSyncOpDel         uint8 = 2 // Replicated LWW KV tombstone delete
	KVSyncOpLockReq     uint8 = 3 // Quorum distributed lock proposal
	KVSyncOpLockGrant   uint8 = 4 // Peer vote: GRANT lock
	KVSyncOpLockDeny    uint8 = 5 // Peer vote: DENY lock (carries current holder + fencing token)
	KVSyncOpLockRelease uint8 = 6 // Replicated lock release
	KVSyncOpDigest      uint8 = 7 // 64-bit state digest gossip
)

var (
	ErrKVSyncShort   = errors.New("wire: truncated SYNK frame")
	ErrKVSyncMagic   = errors.New("wire: invalid SYNK magic")
	ErrKVSyncVersion = errors.New("wire: unsupported SYNK version")
	ErrKVSyncMAC     = errors.New("wire: invalid SYNK SipHash-2-4 MAC")
)

// KVSyncMsg is the lightweight, SipHash-2-4 authenticated binary replication & distributed locking
// wire frame exchanged directly between swarm nodes over UDP (zero JSON / zero human language).
//
// Layout:
//   [0..3]   Magic ("SYNK")
//   [4]      Version (1)
//   [5]      Op (1..7)
//   [6]      KeyLen (<=64)
//   [7]      ValLen (<=176)
//   [8..11]  MsgID (u32 BE)
//   [12..15] TTLMS (u32 BE)
//   [16..23] LamportTS (u64 BE)
//   [24..31] Token (u64 BE: monotonic fencing token or state digest)
//   [32..47] OriginID (16B NUL-padded ASCII node identifier)
//   [48..]   Key (KeyLen bytes) + Val (ValLen bytes)
//   [end-8:] SipHash-2-4 MAC (8B BE) over all preceding bytes
type KVSyncMsg struct {
	Op        uint8
	MsgID     uint32
	TTLMS     uint32
	LamportTS uint64
	Token     uint64
	OriginID  string
	Key       []byte
	Val       []byte
	MAC       uint64
}

// MarshalSigned serializes the binary SYNK frame and appends its 64-bit SipHash-2-4 MAC.
func (m KVSyncMsg) MarshalSigned(k0, k1 uint64) ([]byte, error) {
	if len(m.Key) > KVSyncMaxKey {
		return nil, fmt.Errorf("wire: SYNK key len %d > %d", len(m.Key), KVSyncMaxKey)
	}
	if len(m.Val) > KVSyncMaxVal {
		return nil, fmt.Errorf("wire: SYNK val len %d > %d", len(m.Val), KVSyncMaxVal)
	}

	bodyEnd := KVSyncHeaderLen + len(m.Key) + len(m.Val)
	buf := make([]byte, bodyEnd+KVSyncMACLen)
	binary.BigEndian.PutUint32(buf[0:4], KVSyncMagic)
	buf[4] = KVSyncVersion
	buf[5] = m.Op
	buf[6] = byte(len(m.Key))
	buf[7] = byte(len(m.Val))
	binary.BigEndian.PutUint32(buf[8:12], m.MsgID)
	binary.BigEndian.PutUint32(buf[12:16], m.TTLMS)
	binary.BigEndian.PutUint64(buf[16:24], m.LamportTS)
	binary.BigEndian.PutUint64(buf[24:32], m.Token)
	copy(buf[32:48], m.OriginID)
	copy(buf[KVSyncHeaderLen:KVSyncHeaderLen+len(m.Key)], m.Key)
	copy(buf[KVSyncHeaderLen+len(m.Key):bodyEnd], m.Val)

	mac := SipHash24(k0, k1, buf[:bodyEnd])
	binary.BigEndian.PutUint64(buf[bodyEnd:bodyEnd+KVSyncMACLen], mac)
	return buf, nil
}

// UnmarshalKVSyncVerified decodes and cryptographically verifies a signed binary SYNK frame.
func UnmarshalKVSyncVerified(buf []byte, k0, k1 uint64) (KVSyncMsg, error) {
	if len(buf) < KVSyncHeaderLen+KVSyncMACLen {
		return KVSyncMsg{}, fmt.Errorf("%w: got %d bytes", ErrKVSyncShort, len(buf))
	}
	magic := binary.BigEndian.Uint32(buf[0:4])
	if magic != KVSyncMagic {
		return KVSyncMsg{}, fmt.Errorf("%w: 0x%08x", ErrKVSyncMagic, magic)
	}
	if buf[4] != KVSyncVersion {
		return KVSyncMsg{}, fmt.Errorf("%w: %d", ErrKVSyncVersion, buf[4])
	}
	kLen := int(buf[6])
	vLen := int(buf[7])
	expectedLen := KVSyncHeaderLen + kLen + vLen + KVSyncMACLen
	if kLen > KVSyncMaxKey || vLen > KVSyncMaxVal || len(buf) != expectedLen {
		return KVSyncMsg{}, fmt.Errorf("%w: len=%d expected=%d", ErrKVSyncShort, len(buf), expectedLen)
	}

	bodyEnd := KVSyncHeaderLen + kLen + vLen
	provided := binary.BigEndian.Uint64(buf[bodyEnd : bodyEnd+KVSyncMACLen])
	expected := SipHash24(k0, k1, buf[:bodyEnd])
	if (provided ^ expected) != 0 {
		return KVSyncMsg{}, ErrKVSyncMAC
	}

	var m KVSyncMsg
	m.Op = buf[5]
	m.MsgID = binary.BigEndian.Uint32(buf[8:12])
	m.TTLMS = binary.BigEndian.Uint32(buf[12:16])
	m.LamportTS = binary.BigEndian.Uint64(buf[16:24])
	m.Token = binary.BigEndian.Uint64(buf[24:32])
	m.OriginID = strings.TrimRight(string(buf[32:48]), "\x00")
	if kLen > 0 {
		m.Key = append([]byte(nil), buf[KVSyncHeaderLen:KVSyncHeaderLen+kLen]...)
	}
	if vLen > 0 {
		m.Val = append([]byte(nil), buf[KVSyncHeaderLen+kLen:bodyEnd]...)
	}
	m.MAC = provided
	return m, nil
}
