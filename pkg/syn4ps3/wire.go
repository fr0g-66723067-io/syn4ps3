package syn4ps3

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// Default network ports, wire frame sizes, and protocol limits.
const (
	V1DefaultPort = wire.DefaultPort
	V1FrameSize   = wire.FrameSize
	V1PayloadLen  = wire.PayloadLen
	V1OutputLen   = wire.OutputLen

	V2DefaultPort = wire.V2DefaultPort
	V2FrameSize   = wire.V2FrameSize
	V2InDim       = wire.V2InDim
	V2OutDim      = wire.V2OutDim
	V2MaxModels   = wire.V2MaxModels
	V2MaxBatch    = wire.V2MaxBatch
	V2MaxPlugins  = wire.V2MaxPlugins

	KVSyncPort         = wire.KVSyncPort
	SwarmOperandMax    = wire.SwarmOperandMax
	SwarmResultSize    = wire.SwarmResultSize
	SwarmResultDataMax = wire.SwarmOperandMax
	MaxBlobChunks      = wire.MaxBlobChunks

	V2OpInfer         = wire.V2OpInfer
	V2OpBatchInfer    = wire.V2OpBatchInfer
	V2OpPolicyEnforce = wire.V2OpPolicyEnforce
	V2OpFlowInfer     = wire.V2OpFlowInfer
	V2OpPing          = wire.V2OpPing
	V2OpStats         = wire.V2OpStats
	V2OpWeightDelta   = wire.V2OpWeightDelta
	V2OpPolicySet     = wire.V2OpPolicySet
	V2OpFlowReset     = wire.V2OpFlowReset
	V2OpSwarmIntent   = wire.V2OpSwarmIntent
	V2OpPluginExec    = wire.V2OpPluginExec
	V2OpSwarmForward  = wire.V2OpSwarmForward
	V2OpRespBit       = wire.V2OpRespBit

	SwarmStatusOK       = wire.SwarmStatusOK
	SwarmStatusSandbox  = wire.SwarmStatusSandbox
	SwarmStatusNotFound = wire.SwarmStatusNotFound
	SwarmStatusIO       = wire.SwarmStatusIO
	SwarmStatusInvalid  = wire.SwarmStatusInvalid
	SwarmStatusBusy     = wire.SwarmStatusBusy

	BlobKindFile     = wire.BlobKindFile
	BlobKindModel    = wire.BlobKindModel
	BlobKindSysModel = wire.BlobKindSysModel
)

// Wire frame and decoded payload types.
type (
	V1Frame          = wire.Frame
	V2Frame          = wire.V2Frame
	V2InferItem      = wire.V2InferItem
	V2FlowSummary    = wire.V2FlowSummary
	V2StatsPayload   = wire.V2StatsPayload
	SwarmResult      = wire.SwarmResult
	KVSyncMsg        = wire.KVSyncMsg
	BlobChunkPayload = wire.BlobChunkPayload
)

// ParseHexKey128 decodes a 32-hex-character 128-bit SipHash-2-4 key and rejects all-zero keys.
func ParseHexKey128(hexKey string) (k0, k1 uint64, err error) {
	return wire.ParseHexKey128(hexKey)
}

// LoadKeyFile reads and validates a 32-hex-character 128-bit SipHash-2-4 secret key from a regular file.
func LoadKeyFile(path string) (k0, k1 uint64, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, fmt.Errorf("stat key file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return 0, 0, fmt.Errorf("key file %q must be a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, fmt.Errorf("open key file %q: %w", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return 0, 0, fmt.Errorf("read key file %q: %w", path, err)
	}
	return wire.ParseHexKey128(strings.TrimSpace(string(raw)))
}

// GenerateKey128 generates a cryptographically random, non-zero 128-bit SipHash-2-4 key.
func GenerateKey128() (hexKey string, k0, k1 uint64, err error) {
	var buf [16]byte
	for {
		if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
			return "", 0, 0, fmt.Errorf("generate 128-bit key: %w", err)
		}
		hexKey = hex.EncodeToString(buf[:])
		k0, k1, err = wire.ParseHexKey128(hexKey)
		if err == nil {
			return hexKey, k0, k1, nil
		}
	}
}

// SipHash24 computes the standard 64-bit SipHash-2-4 keyed MAC over msg.
func SipHash24(k0, k1 uint64, msg []byte) uint64 {
	return wire.SipHash24(k0, k1, msg)
}

// EqualMAC64 compares two 64-bit MAC tags in constant time.
func EqualMAC64(a, b uint64) bool {
	return wire.EqualMAC64(a, b)
}

// VerifyV2ControlMAC verifies the domain-separated SipHash-2-4 control MAC on a v2 request frame.
func VerifyV2ControlMAC(k0, k1 uint64, frame V2Frame) bool {
	return wire.VerifyV2ControlMAC(k0, k1, frame)
}

// SignV2ReplyMAC writes the domain-separated SipHash-2-4 reply MAC into frame.Body[24..31].
func SignV2ReplyMAC(k0, k1 uint64, frame *V2Frame) {
	wire.SignV2ReplyMAC32(k0, k1, frame)
}

// VerifyV2ReplyMAC verifies the domain-separated SipHash-2-4 reply MAC on a v2 XDP response.
func VerifyV2ReplyMAC(k0, k1 uint64, frame V2Frame) bool {
	return wire.VerifyV2ReplyMAC32(k0, k1, frame)
}

// NewV1Request constructs a 29-byte "SYN4" inference request frame.
func NewV1Request(seq uint32, input [V1PayloadLen]int8) V1Frame {
	return wire.NewRequest(seq, input)
}

// UnmarshalV1Frame parses a raw 29-byte "SYN4" frame.
func UnmarshalV1Frame(data []byte) (V1Frame, error) {
	return wire.UnmarshalBinary(data)
}

// UnmarshalV2Frame parses a raw 272-byte "SYN5" frame.
func UnmarshalV2Frame(data []byte) (V2Frame, error) {
	return wire.UnmarshalV2(data)
}

// NewV2Infer constructs an OP_INFER single 64-D inference request frame.
func NewV2Infer(seq uint32, modelID uint8, input [V2InDim]int8) V2Frame {
	return wire.NewV2Infer(seq, modelID, input)
}

// NewV2BatchInfer constructs an OP_BATCH_INFER request carrying 1..4 64-D vectors.
func NewV2BatchInfer(seq uint32, modelID uint8, inputs [][V2InDim]int8) V2Frame {
	return wire.NewV2BatchInfer(seq, modelID, inputs)
}

// NewV2PolicyEnforce constructs an OP_POLICY_ENFORCE inference + inline-drop request.
func NewV2PolicyEnforce(seq uint32, modelID uint8, input [V2InDim]int8) V2Frame {
	return wire.NewV2PolicyEnforce(seq, modelID, input)
}

// NewV2FlowInfer constructs an OP_FLOW_INFER query for targetIP (nil = sender IP).
func NewV2FlowInfer(seq uint32, modelID uint8, targetIP net.IP) V2Frame {
	return wire.NewV2FlowInfer(seq, modelID, targetIP)
}

// NewV2Ping constructs an OP_PING liveness frame.
func NewV2Ping(seq uint32, modelID uint8) V2Frame {
	return wire.NewV2Ping(seq, modelID)
}

// NewV2Stats constructs an OP_STATS per-CPU counter query frame.
func NewV2Stats(seq uint32, modelID uint8) V2Frame {
	return wire.NewV2Stats(seq, modelID)
}

// NewV2WeightDelta constructs a SipHash-2-4 authenticated OP_WEIGHT_DELTA frame.
func NewV2WeightDelta(seq uint32, modelID uint8, k0, k1 uint64, updateSeq uint32, neuron uint8, dw3 [16]int8, db3 int32) V2Frame {
	return wire.NewV2WeightDelta(seq, modelID, k0, k1, updateSeq, neuron, dw3, db3)
}

// NewV2PolicySet constructs a SipHash-2-4 authenticated OP_POLICY_SET frame.
func NewV2PolicySet(seq uint32, modelID uint8, k0, k1 uint64, updateSeq, policyMask uint32, inlineEnforce bool, evalStride, confThreshold, inlineModelID uint8) V2Frame {
	return wire.NewV2PolicySet(seq, modelID, k0, k1, updateSeq, policyMask, inlineEnforce, evalStride, confThreshold, inlineModelID)
}

// NewV2FlowReset constructs a SipHash-2-4 authenticated OP_FLOW_RESET frame.
func NewV2FlowReset(seq uint32, modelID uint8, k0, k1 uint64, updateSeq uint32, targetIP net.IP) V2Frame {
	return wire.NewV2FlowReset(seq, modelID, k0, k1, updateSeq, targetIP)
}

// NewV2SwarmIntent constructs a SipHash-2-4 authenticated OP_SWARM_INTENT frame.
func NewV2SwarmIntent(seq uint32, modelID uint8, k0, k1 uint64, taskSeq uint32, replyPort uint16, subop uint8, latent [V2InDim]int8, operand []byte) V2Frame {
	return wire.NewV2SwarmIntent(seq, modelID, k0, k1, taskSeq, replyPort, subop, latent, operand)
}

// NewV2PluginExec constructs a SipHash-2-4 authenticated OP_PLUGIN_EXEC frame.
func NewV2PluginExec(seq uint32, modelID uint8, k0, k1 uint64, taskSeq uint32, slot uint8, payload []byte) V2Frame {
	return wire.NewV2PluginExec(seq, modelID, k0, k1, taskSeq, slot, payload)
}

// NewV2SwarmForward constructs a SipHash-2-4 authenticated OP_SWARM_FORWARD frame.
func NewV2SwarmForward(seq uint32, srcModelID uint8, k0, k1 uint64, taskSeq uint32, peerSlot, dstModelID uint8, latent [V2InDim]int8) V2Frame {
	return wire.NewV2SwarmForward(seq, srcModelID, k0, k1, taskSeq, peerSlot, dstModelID, latent)
}

// EncodeBinaryOperand packs a compact key/value TLV operand (<= 176 bytes).
func EncodeBinaryOperand(key, val []byte) ([]byte, error) {
	return wire.EncodeBinaryOperand(key, val)
}

// DecodeBinaryOperand unpacks a compact key/value TLV operand.
func DecodeBinaryOperand(buf []byte) (key, val []byte, err error) {
	return wire.DecodeBinaryOperand(buf)
}

// UnmarshalSwarmResultVerified parses and verifies a 264-byte signed "SWR1" SwarmResult frame.
func UnmarshalSwarmResultVerified(buf []byte, k0, k1 uint64) (SwarmResult, error) {
	return wire.UnmarshalSwarmResultVerified(buf, k0, k1)
}
