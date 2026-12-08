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
}
