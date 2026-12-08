package wire

import (
	"errors"
	"testing"
)

func TestV2FrameRoundTrip(t *testing.T) {
	var in [V2InDim]int8
	for i := range in {
		in[i] = int8(i - 32)
	}
	req := NewV2Infer(99, 3, in)
	raw := req.MarshalBinary()
	if len(raw) != V2FrameSize {
		t.Fatalf("expected %d bytes, got %d", V2FrameSize, len(raw))
	}
	if string(raw[0:4]) != "SYN5" {
		t.Fatalf("unexpected magic: %q", string(raw[0:4]))
	}
	dec, err := UnmarshalV2(raw)
	if err != nil {
		t.Fatalf("UnmarshalV2: %v", err)
	}
	if dec != req {
		t.Fatalf("round-trip mismatch")
	}
}

func TestV2UnmarshalErrors(t *testing.T) {
	if _, err := UnmarshalV2(make([]byte, 10)); !errors.Is(err, ErrV2FrameLen) {
		t.Fatalf("expected ErrV2FrameLen, got %v", err)
	}
	if _, err := UnmarshalV2(make([]byte, V2FrameSize)); !errors.Is(err, ErrV2Magic) {
		t.Fatalf("expected ErrV2Magic, got %v", err)
	}
}

func TestSipHash24OfficialVector(t *testing.T) {
	// Official SipHash-2-4 test vector (Aumasson & Bernstein):
	// key = 00 01 .. 0f, msg = 00 01 .. 0e (15 bytes) -> 0xa129ca6149be45e5
	k0, k1, err := ParseHexKey128(DefaultSipHashKeyHex)
	if err != nil {
		t.Fatalf("ParseHexKey128: %v", err)
	}
	msg15 := make([]byte, 15)
	for i := range msg15 {
		msg15[i] = byte(i)
	}
	got := SipHash24(k0, k1, msg15)
	const want uint64 = 0xa129ca6149be45e5
	if got != want {
		t.Fatalf("SipHash24 official vector mismatch: got 0x%016x want 0x%016x", got, want)
	}

	// Verify signed SwarmResult round-trip & tamper rejection
	r := SwarmResult{TaskSeq: 7, Action: 2, Status: SwarmStatusOK, DataLen: 3}
	copy(r.Data[:], []byte("abc"))
	signed := r.MarshalSigned(k0, k1)
	dec, err := UnmarshalSwarmResultVerified(signed, k0, k1)
	if err != nil || dec.TaskSeq != 7 {
		t.Fatalf("UnmarshalSwarmResultVerified failed: %v", err)
	}
	signed[90] ^= 0x01 // tamper payload
	if _, err := UnmarshalSwarmResultVerified(signed, k0, k1); !errors.Is(err, ErrSwarmResultMAC) {
		t.Fatalf("expected ErrSwarmResultMAC on tampered SwarmResult, got %v", err)
	}

	// Verify signed binary SYNK peer replication / locking frame round-trip & tamper rejection
	sm := KVSyncMsg{
		Op:        KVSyncOpLockReq,
		MsgID:     42,
		TTLMS:     5000,
		LamportTS: 19,
		Token:     77,
		OriginID:  "n1",
		Key:       []byte("adapt-model-0"),
		Val:       []byte("v1"),
	}
	sraw, err := sm.MarshalSigned(k0, k1)
	if err != nil {
		t.Fatalf("KVSyncMsg.MarshalSigned: %v", err)
	}
	sdec, err := UnmarshalKVSyncVerified(sraw, k0, k1)
	if err != nil || sdec.OriginID != "n1" || sdec.Token != 77 || string(sdec.Key) != "adapt-model-0" {
		t.Fatalf("UnmarshalKVSyncVerified mismatch: %+v err=%v", sdec, err)
	}
	sraw[10] ^= 0x80
	if _, err := UnmarshalKVSyncVerified(sraw, k0, k1); !errors.Is(err, ErrKVSyncMAC) {
		t.Fatalf("expected ErrKVSyncMAC on tampered SYNK frame, got %v", err)
	}
}
