package wire

import "testing"

func FuzzUnmarshalBinary(f *testing.F) {
	req := NewRequest(1, [PayloadLen]int8{1, -2, 3})
	f.Add(req.MarshalBinary())
	f.Add([]byte{})
	f.Add(make([]byte, FrameSize-1))
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := UnmarshalBinary(data)
		if err == nil {
			_ = fr.MarshalBinary()
		}
	})
}

func FuzzUnmarshalV2(f *testing.F) {
	f.Add(NewV2Ping(1, 0).MarshalBinary())
	f.Add([]byte{})
	f.Add(make([]byte, V2FrameSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := UnmarshalV2(data)
		if err == nil {
			_ = fr.MarshalBinary()
			_ = fr.DecodeInferResults()
			_ = fr.DecodeStats()
			_ = fr.DecodeFlowSummary()
		}
	})
}

func FuzzUnmarshalSwarmResultVerified(f *testing.F) {
	k0, k1, _ := ParseHexKey128(DefaultSipHashKeyHex)
	res := SwarmResult{TaskSeq: 1, Action: 1, Status: SwarmStatusOK, DataLen: 4}
	copy(res.Data[:], []byte("test"))
	f.Add(res.MarshalSigned(k0, k1))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = UnmarshalSwarmResultVerified(data, k0, k1)
	})
}

func FuzzUnmarshalKVSyncVerified(f *testing.F) {
	k0, k1, _ := ParseHexKey128(DefaultSipHashKeyHex)
	fr := KVSyncMsg{Op: KVSyncOpSyncReq, MsgID: 1, OriginID: "n1"}
	raw, _ := fr.MarshalSigned(k0, k1)
	f.Add(raw)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = UnmarshalKVSyncVerified(data, k0, k1)
	})
}

func FuzzDecodeBinaryOperand(f *testing.F) {
	enc, _ := EncodeBinaryOperand([]byte("k"), []byte("v"))
	f.Add(enc)
	f.Add([]byte{0, 0})
	f.Add([]byte{0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = DecodeBinaryOperand(data)
	})
}

func FuzzDecodeBlobChunk(f *testing.F) {
	enc, _ := EncodeBlobChunk(BlobChunkPayload{
		Kind:        BlobKindFile,
		ModelID:     0,
		ChunkIdx:    0,
		TotalChunks: 1,
		HashPrefix:  0x12345678,
		Data:        []byte("data"),
	})
	f.Add(enc)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeBlobChunk(data)
	})
}
