package wire

import (
	"errors"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	input := [PayloadLen]int8{-128, -64, -1, 0, 1, 2, 3, 4, 10, 20, 30, 40, 50, 60, 126, 127}
	req := NewRequest(42, input)
	raw := req.MarshalBinary()

	if len(raw) != FrameSize {
		t.Fatalf("expected %d bytes, got %d", FrameSize, len(raw))
	}
	if string(raw[0:4]) != "SYN4" {
		t.Fatalf("unexpected magic bytes: %q", string(raw[0:4]))
	}

	decoded, err := UnmarshalBinary(raw)
	if err != nil {
		t.Fatalf("UnmarshalBinary failed: %v", err)
	}
	if decoded != req {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, req)
	}
}

func TestUnmarshalErrors(t *testing.T) {
	if _, err := UnmarshalBinary(make([]byte, FrameSize-1)); !errors.Is(err, ErrShortFrame) {
		t.Fatalf("expected ErrShortFrame, got %v", err)
	}
	bad := make([]byte, FrameSize)
	if _, err := UnmarshalBinary(bad); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("expected ErrInvalidMagic, got %v", err)
	}
}
