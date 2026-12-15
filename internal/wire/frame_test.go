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

func TestBlobChunkSysModelRoundTrip(t *testing.T) {
	want := BlobChunkPayload{
		Kind:        BlobKindSysModel,
		ModelID:     2,
		ChunkIdx:    3,
		TotalChunks: 19,
		HashPrefix:  0xdeadbeefcafebabe,
		Data:        []byte{0x00, 0x7f, 0x80, 0xff, 0x42},
	}
	raw, err := EncodeBlobChunk(want)
	if err != nil {
		t.Fatalf("EncodeBlobChunk: %v", err)
	}
	got, err := DecodeBlobChunk(raw)
	if err != nil {
		t.Fatalf("DecodeBlobChunk: %v", err)
	}
	if got.Kind != want.Kind || got.ModelID != want.ModelID || got.ChunkIdx != want.ChunkIdx ||
		got.TotalChunks != want.TotalChunks || got.HashPrefix != want.HashPrefix ||
		string(got.Data) != string(want.Data) {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	// Unknown kinds above BlobKindSysModel must still be rejected on both paths.
	bad := append([]byte(nil), raw...)
	bad[0] = BlobKindSysModel + 1
	if _, err := DecodeBlobChunk(bad); err == nil {
		t.Fatal("DecodeBlobChunk accepted unknown blob kind")
	}
	want.Kind = BlobKindSysModel + 1
	if _, err := EncodeBlobChunk(want); err == nil {
		t.Fatal("EncodeBlobChunk accepted unknown blob kind")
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
