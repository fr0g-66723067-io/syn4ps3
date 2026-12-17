package syn4ps3

import (
	"crypto/ed25519"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

// Signed "SYNS" model envelope format constants and raw binary model size.
const (
	V2ModelRawSize              = nn.V2ModelRawSize
	SysModelSignedMagic         = nn.SysModelSignedMagic
	SysModelSignedVersion       = nn.SysModelSignedVersion
	SysModelSignedHeaderBytes   = nn.SysModelSignedHeaderBytes
	SysModelSignedVersion2      = nn.SysModelSignedVersion2
	SysModelSignedV2HeaderBytes = nn.SysModelSignedV2HeaderBytes
)

// Sentinel errors returned by SYNS model verification and anti-rollback checks.
var (
	ErrSysModelNotEnvelope   = nn.ErrSysModelNotEnvelope
	ErrSysModelEpochRollback = nn.ErrSysModelEpochRollback
)

// EncodeV2ModelRaw serializes m into the exact 2,928-byte little-endian struct
// v2_model binary layout expected by Linux eBPF maps and SYNS envelopes.
func EncodeV2ModelRaw(m V2Model) ([]byte, error) {
	return nn.EncodeV2ModelRaw(m)
}

// DecodeV2ModelRaw decodes and validates a 2,928-byte little-endian struct
// v2_model binary payload.
func DecodeV2ModelRaw(raw []byte) (V2Model, error) {
	return nn.DecodeV2ModelRaw(raw)
}

// GenerateSysModelKeypair generates a fresh Ed25519 keypair for signing SYNS
// model envelopes.
func GenerateSysModelKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return nn.GenerateSysModelKeypair()
}

// ParseEd25519PublicKeyHex decodes a 32-byte Ed25519 public key from hex.
func ParseEd25519PublicKeyHex(s string) (ed25519.PublicKey, error) {
	return nn.ParseEd25519PublicKeyHex(s)
}

// ParseEd25519PrivateKeyHex decodes a 64-byte Ed25519 private key (or 32-byte
// seed) from hex.
func ParseEd25519PrivateKeyHex(s string) (ed25519.PrivateKey, error) {
	return nn.ParseEd25519PrivateKeyHex(s)
}

// LoadEd25519PublicKey loads an Ed25519 public key from a file path if it
// exists, or decodes the argument directly as hex.
func LoadEd25519PublicKey(pathOrHex string) (ed25519.PublicKey, error) {
	return nn.LoadEd25519PublicKey(pathOrHex)
}

// LoadEd25519PrivateKey loads an Ed25519 private key from a file path if it
// exists, or decodes the argument directly as hex.
func LoadEd25519PrivateKey(pathOrHex string) (ed25519.PrivateKey, error) {
	return nn.LoadEd25519PrivateKey(pathOrHex)
}

// WriteEd25519KeypairFiles generates and writes an Ed25519 keypair to privPath
// (0600) and pubPath (0644) as lowercase hex, returning the public key.
func WriteEd25519KeypairFiles(privPath, pubPath string) (ed25519.PublicKey, error) {
	return nn.WriteEd25519KeypairFiles(privPath, pubPath)
}

// SignSysModel encodes m into the canonical 2,928-byte raw layout and signs it
// as a v1 SYNS envelope. Prefer SignSysModelWithEpoch for monotonic
// anti-rollback protection.
func SignSysModel(m V2Model, priv ed25519.PrivateKey) ([]byte, error) {
	return nn.SignSysModel(m, priv)
}

// SignSysModelWithEpoch encodes m into the canonical 2,928-byte raw layout and
// signs it as a v2 SYNS envelope carrying a monotonic anti-rollback epoch.
func SignSysModelWithEpoch(m V2Model, priv ed25519.PrivateKey, epoch uint64) ([]byte, error) {
	return nn.SignSysModelWithEpoch(m, priv, epoch)
}

// VerifySysModel verifies a SYNS v1 or v2 envelope's Ed25519 signature (with
// no epoch floor) and decodes and validates the inner V2Model.
func VerifySysModel(envelope []byte, pub ed25519.PublicKey) (V2Model, error) {
	return nn.VerifySysModel(envelope, pub)
}

// VerifySysModelWithEpoch verifies a SYNS v1 or v2 envelope's Ed25519
// signature, enforces minEpoch (returning ErrSysModelEpochRollback on rollback),
// decodes and validates the inner V2Model, and returns the model, verified
// epoch, and lowercase hex SHA-256 digest of the inner payload.
func VerifySysModelWithEpoch(envelope []byte, pub ed25519.PublicKey, minEpoch uint64) (model V2Model, epoch uint64, sha256Hex string, err error) {
	return nn.VerifySysModelWithEpoch(envelope, pub, minEpoch)
}

// SignSysModelRaw signs raw model bytes into a 72-byte-header v1 SYNS envelope.
func SignSysModelRaw(rawModel []byte, priv ed25519.PrivateKey) ([]byte, error) {
	return nn.SignSysModelRaw(rawModel, priv)
}

// SignSysModelRawWithEpoch signs raw model bytes into an 80-byte-header v2 SYNS
// envelope binding magic, version, reserved bytes, epoch, and payload.
func SignSysModelRawWithEpoch(rawModel []byte, priv ed25519.PrivateKey, epoch uint64) ([]byte, error) {
	return nn.SignSysModelRawWithEpoch(rawModel, priv, epoch)
}

// IsSignedSysModelEnvelope reports whether b starts with the "SYNS" magic and
// has at least the fixed header length for its version.
func IsSignedSysModelEnvelope(b []byte) bool {
	return nn.IsSignedSysModelEnvelope(b)
}

// VerifySysModelEnvelope validates a SYNS v1/v2 envelope's Ed25519 signature
// with no anti-rollback floor and returns the inner payload bytes.
func VerifySysModelEnvelope(envelope []byte, pub ed25519.PublicKey) ([]byte, error) {
	return nn.VerifySysModelEnvelope(envelope, pub)
}

// VerifySysModelEnvelopeWithEpoch validates a SYNS v1/v2 envelope's Ed25519
// signature, enforces minEpoch, and returns the inner payload bytes and epoch.
func VerifySysModelEnvelopeWithEpoch(envelope []byte, pub ed25519.PublicKey, minEpoch uint64) (rawModel []byte, epoch uint64, err error) {
	return nn.VerifySysModelEnvelopeWithEpoch(envelope, pub, minEpoch)
}

// UnwrapSysModelPayload unwraps a raw, JSON, or SYNS-enveloped model payload.
// When pub is non-nil it enforces fail-closed Ed25519 verification; when pub
// is nil it strips any SYNS header in unsigned dev mode and returns the inner
// bytes and SHA-256 hex digest.
func UnwrapSysModelPayload(payload []byte, pub ed25519.PublicKey) (rawOrJSON []byte, signed bool, sha256Hex string, err error) {
	return nn.UnwrapSysModelPayload(payload, pub)
}

// UnwrapSysModelPayloadWithEpoch is like UnwrapSysModelPayload and additionally
// enforces minEpoch and returns the verified envelope epoch.
func UnwrapSysModelPayloadWithEpoch(payload []byte, pub ed25519.PublicKey, minEpoch uint64) (rawOrJSON []byte, signed bool, epoch uint64, sha256Hex string, err error) {
	return nn.UnwrapSysModelPayloadWithEpoch(payload, pub, minEpoch)
}

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	return nn.SHA256Hex(b)
}
