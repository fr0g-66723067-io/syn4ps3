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

	KVSyncOpPut          uint8 = 1  // Replicated LWW KV set
	KVSyncOpDel          uint8 = 2  // Replicated LWW KV tombstone delete
	KVSyncOpLockReq      uint8 = 3  // Quorum distributed lock proposal
	KVSyncOpLockGrant    uint8 = 4  // Peer vote: GRANT lock
	KVSyncOpLockDeny     uint8 = 5  // Peer vote: DENY lock (carries current holder + fencing token)
	KVSyncOpLockRelease  uint8 = 6  // Replicated lock release
	KVSyncOpDigest       uint8 = 7  // 64-bit state digest gossip
	KVSyncOpSyncReq      uint8 = 8  // Anti-entropy snapshot pull on digest mismatch
	KVSyncOpBlobChunk    uint8 = 9  // Chunked multi-KB binary blob / live model transfer
	KVSyncOpBlobAck      uint8 = 10 // Verified blob completion ACK
	KVSyncOpFullSnapshot uint8 = 11 // Live entry sent during GC-watermark snapshot replacement

	BlobKindFile     uint8 = 0 // Write reassembled blob atomically under sandbox blobs/<name>
	BlobKindModel    uint8 = 1 // Hot-swap reassembled 2,928-byte v2_model into live XDP v2_model_map
	BlobKindSysModel uint8 = 2 // Hot-swap reassembled 2,928-byte v2_model into live pinned sys_model_map

	BlobChunkHeaderLen = 14
	BlobChunkMaxData   = KVSyncMaxVal - BlobChunkHeaderLen // 162 bytes/chunk
	// MaxBlobChunks bounds chunked transfers to 64 KiB (ceil(65536/162) = 405).
	MaxBlobChunks = 405
	// KVSyncMaxOriginLen is the fixed 16-byte OriginID wire field width.
	KVSyncMaxOriginLen = 16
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
//
//	[0..3]   Magic ("SYNK")
//	[4]      Version (1)
//	[5]      Op (1..11)
//	[6]      KeyLen (<=64)
//	[7]      ValLen (<=176)
//	[8..11]  MsgID (u32 BE)
//	[12..15] TTLMS (u32 BE)
//	[16..23] LamportTS (u64 BE)
//	[24..31] Token (u64 BE: monotonic fencing token or state digest)
//	[32..47] OriginID (16B NUL-padded ASCII node identifier)
//	[48..]   Key (KeyLen bytes) + Val (ValLen bytes)
//	[end-8:] SipHash-2-4 MAC (8B BE) over all preceding bytes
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

// MarshalSigned serializes the binary SYNK frame and appends its domain-separated SipHash-2-4 MAC.
func (m KVSyncMsg) MarshalSigned(k0, k1 uint64) ([]byte, error) {
	if k0 == 0 && k1 == 0 {
		return nil, ErrZeroAuthKey
	}
	if m.Op == 0 || m.Op > KVSyncOpFullSnapshot {
		return nil, fmt.Errorf("wire: invalid SYNK op %d", m.Op)
	}
	if len(m.OriginID) > KVSyncMaxOriginLen {
		return nil, fmt.Errorf("wire: SYNK origin_id len %d > %d", len(m.OriginID), KVSyncMaxOriginLen)
	}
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

	mac := SipHash24Domain(k0, k1, DomainSYNK, buf[:bodyEnd])
	binary.BigEndian.PutUint64(buf[bodyEnd:bodyEnd+KVSyncMACLen], mac)
	return buf, nil
}

// UnmarshalKVSyncVerified decodes and cryptographically verifies a signed binary SYNK frame.
func UnmarshalKVSyncVerified(buf []byte, k0, k1 uint64) (KVSyncMsg, error) {
	if k0 == 0 && k1 == 0 {
		return KVSyncMsg{}, ErrZeroAuthKey
	}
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
	expected := SipHash24Domain(k0, k1, DomainSYNK, buf[:bodyEnd])
	if !EqualMAC64(provided, expected) {
		return KVSyncMsg{}, ErrKVSyncMAC
	}

	var m KVSyncMsg
	m.Op = buf[5]
	if m.Op == 0 || m.Op > KVSyncOpFullSnapshot {
		return KVSyncMsg{}, fmt.Errorf("wire: invalid SYNK op %d", m.Op)
	}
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

// BlobChunkPayload packs one chunk of a multi-KB binary blob or 2,928-byte v2_model inside KVSyncMsg.Val.
type BlobChunkPayload struct {
	Kind        uint8
	ModelID     uint8
	ChunkIdx    uint16
	TotalChunks uint16
	HashPrefix  uint64
	Data        []byte
}

// EncodeBlobChunk validates and encodes a BlobChunkPayload into KVSyncMsg.Val bytes.
func EncodeBlobChunk(c BlobChunkPayload) ([]byte, error) {
	if c.Kind > BlobKindSysModel {
		return nil, fmt.Errorf("wire: unknown blob kind %d", c.Kind)
	}
	if c.TotalChunks == 0 || int(c.TotalChunks) > MaxBlobChunks {
		return nil, fmt.Errorf("wire: invalid total_chunks %d (must be 1..%d)", c.TotalChunks, MaxBlobChunks)
	}
	if c.ChunkIdx >= c.TotalChunks {
		return nil, fmt.Errorf("wire: chunk_idx %d >= total_chunks %d", c.ChunkIdx, c.TotalChunks)
	}
	if len(c.Data) > BlobChunkMaxData {
		return nil, fmt.Errorf("wire: blob chunk data %d > %d", len(c.Data), BlobChunkMaxData)
	}
	out := make([]byte, BlobChunkHeaderLen+len(c.Data))
	out[0] = c.Kind
	out[1] = c.ModelID
	binary.BigEndian.PutUint16(out[2:4], c.ChunkIdx)
	binary.BigEndian.PutUint16(out[4:6], c.TotalChunks)
	binary.BigEndian.PutUint64(out[6:14], c.HashPrefix)
	copy(out[14:], c.Data)
	return out, nil
}

// DecodeBlobChunk decodes and validates a BlobChunkPayload from KVSyncMsg.Val bytes.
func DecodeBlobChunk(raw []byte) (BlobChunkPayload, error) {
	if len(raw) < BlobChunkHeaderLen {
		return BlobChunkPayload{}, fmt.Errorf("wire: truncated blob chunk (%d bytes)", len(raw))
	}
	dataLen := len(raw) - BlobChunkHeaderLen
	if dataLen > BlobChunkMaxData {
		return BlobChunkPayload{}, fmt.Errorf("wire: blob chunk data %d > %d", dataLen, BlobChunkMaxData)
	}
	kind := raw[0]
	if kind > BlobKindSysModel {
		return BlobChunkPayload{}, fmt.Errorf("wire: unknown blob kind %d", kind)
	}
	chunkIdx := binary.BigEndian.Uint16(raw[2:4])
	totalChunks := binary.BigEndian.Uint16(raw[4:6])
	if totalChunks == 0 || int(totalChunks) > MaxBlobChunks {
		return BlobChunkPayload{}, fmt.Errorf("wire: invalid total_chunks %d (must be 1..%d)", totalChunks, MaxBlobChunks)
	}
	if chunkIdx >= totalChunks {
		return BlobChunkPayload{}, fmt.Errorf("wire: chunk_idx %d >= total_chunks %d", chunkIdx, totalChunks)
	}
	return BlobChunkPayload{
		Kind:        kind,
		ModelID:     raw[1],
		ChunkIdx:    chunkIdx,
		TotalChunks: totalChunks,
		HashPrefix:  binary.BigEndian.Uint64(raw[6:14]),
		Data:        append([]byte(nil), raw[14:]...),
	}, nil
}
