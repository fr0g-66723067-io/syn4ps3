package nn

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SysModelSignedMagic identifies a binary signed sys_model envelope.
const SysModelSignedMagic = "SYNS"

// SysModelSignedVersion is the current signed envelope format version.
const SysModelSignedVersion uint8 = 1

// SysModelSignedHeaderBytes is the fixed v1 envelope header size:
// [0:4] magic "SYNS", [4] version, [5:8] reserved, [8:72] Ed25519 signature.
const SysModelSignedHeaderBytes = 72

// SysModelSignedVersion2 is the signed envelope format version carrying a
// monotonic anti-rollback epoch.
const SysModelSignedVersion2 uint8 = 2

// SysModelSignedV2HeaderBytes is the fixed v2 envelope header size:
// [0:4] magic "SYNS", [4] version 0x02, [5:8] reserved,
// [8:16] uint64 little-endian epoch, [16:80] Ed25519 signature over
// envelope[0:16] || rawModel.
const SysModelSignedV2HeaderBytes = 80

// ErrSysModelNotEnvelope reports that bytes lack the "SYNS" envelope header.
var ErrSysModelNotEnvelope = errors.New("nn: not a signed SYNS model envelope")

// ErrSysModelEpochRollback reports that a SYNS model would roll back below the
// required anti-rollback epoch floor.
var ErrSysModelEpochRollback = errors.New("nn: SYNS model epoch rollback rejected")

// GenerateSysModelKeypair generates a fresh Ed25519 public/private keypair.
func GenerateSysModelKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	return pub, priv, nil
}

// ParseEd25519PublicKeyHex decodes a 32-byte Ed25519 public key from hex.
func ParseEd25519PublicKeyHex(s string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("decode Ed25519 public key hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d (want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// ParseEd25519PrivateKeyHex decodes a 64-byte Ed25519 private key from hex.
// A 32-byte seed hex is also accepted and expanded.
func ParseEd25519PrivateKeyHex(s string) (ed25519.PrivateKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("decode Ed25519 private key hex: %w", err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("invalid Ed25519 private key length %d (want %d or %d)", len(raw), ed25519.PrivateKeySize, ed25519.SeedSize)
	}
}

// LoadEd25519PublicKey loads a public key from a file path if it exists,
// otherwise decodes the argument directly as hex.
func LoadEd25519PublicKey(pathOrHex string) (ed25519.PublicKey, error) {
	if path := strings.TrimSpace(pathOrHex); path != "" {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read Ed25519 public key %s: %w", path, err)
			}
			return ParseEd25519PublicKeyHex(string(data))
		}
	}
	return ParseEd25519PublicKeyHex(pathOrHex)
}

// LoadEd25519PrivateKey loads a private key from a file path if it exists,
// otherwise decodes the argument directly as hex.
func LoadEd25519PrivateKey(pathOrHex string) (ed25519.PrivateKey, error) {
	if path := strings.TrimSpace(pathOrHex); path != "" {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read Ed25519 private key %s: %w", path, err)
			}
			return ParseEd25519PrivateKeyHex(string(data))
		}
	}
	return ParseEd25519PrivateKeyHex(pathOrHex)
}

// WriteEd25519KeypairFiles writes a fresh keypair to privPath (0600) and
// pubPath (0644) as lowercase hex with a trailing newline, returning the public key.
func WriteEd25519KeypairFiles(privPath, pubPath string) (ed25519.PublicKey, error) {
	pub, priv, err := GenerateSysModelKeypair()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write Ed25519 private key %s: %w", privPath, err)
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("write Ed25519 public key %s: %w", pubPath, err)
	}
	return pub, nil
}

// SignSysModelRaw signs rawModel and returns a SYNS envelope
// (72-byte header + raw model payload).
func SignSysModelRaw(rawModel []byte, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d (want %d)", len(priv), ed25519.PrivateKeySize)
	}
	sig := ed25519.Sign(priv, rawModel)
	env := make([]byte, SysModelSignedHeaderBytes+len(rawModel))
	copy(env[0:4], SysModelSignedMagic)
	env[4] = SysModelSignedVersion
	// env[5:8] reserved zero bytes
	copy(env[8:72], sig)
	copy(env[72:], rawModel)
	return env, nil
}

// SignSysModelRawWithEpoch signs rawModel and returns a SYNS v2 envelope
// (80-byte header + raw model payload) carrying a monotonic anti-rollback epoch.
func SignSysModelRawWithEpoch(rawModel []byte, priv ed25519.PrivateKey, epoch uint64) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d (want %d)", len(priv), ed25519.PrivateKeySize)
	}
	env := make([]byte, SysModelSignedV2HeaderBytes+len(rawModel))
	copy(env[0:4], SysModelSignedMagic)
	env[4] = SysModelSignedVersion2
	// env[5:8] reserved zero bytes
	binary.LittleEndian.PutUint64(env[8:16], epoch)
	copy(env[SysModelSignedV2HeaderBytes:], rawModel)
	// Signature binds header magic/version/reserved/epoch AND the payload.
	signedMsg := make([]byte, 16+len(rawModel))
	copy(signedMsg[:16], env[0:16])
	copy(signedMsg[16:], rawModel)
	sig := ed25519.Sign(priv, signedMsg)
	copy(env[16:80], sig)
	return env, nil
}

// IsSignedSysModelEnvelope reports whether b starts with the SYNS magic and
// is long enough to contain the fixed header for its version.
func IsSignedSysModelEnvelope(b []byte) bool {
	if len(b) < 5 || !bytes.Equal(b[0:4], []byte(SysModelSignedMagic)) {
		return false
	}
	switch b[4] {
	case SysModelSignedVersion2:
		return len(b) >= SysModelSignedV2HeaderBytes
	case SysModelSignedVersion:
		return len(b) >= SysModelSignedHeaderBytes
	default:
		return len(b) >= SysModelSignedHeaderBytes
	}
}

// VerifySysModelEnvelope validates a SYNS envelope (v1 or v2) and its Ed25519
// signature with no anti-rollback floor, returning the raw inner payload slice.
func VerifySysModelEnvelope(envelope []byte, pub ed25519.PublicKey) ([]byte, error) {
	raw, _, err := VerifySysModelEnvelopeWithEpoch(envelope, pub, 0)
	return raw, err
}

// VerifySysModelEnvelopeWithEpoch validates a SYNS envelope (v1 or v2), checks
// its Ed25519 signature, and enforces the monotonic anti-rollback epoch floor.
func VerifySysModelEnvelopeWithEpoch(envelope []byte, pub ed25519.PublicKey, minEpoch uint64) (rawModel []byte, epoch uint64, err error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, 0, fmt.Errorf("invalid Ed25519 public key length %d (want %d)", len(pub), ed25519.PublicKeySize)
	}
	if len(envelope) < 8 {
		return nil, 0, fmt.Errorf("%w: truncated envelope (%d bytes, want >= %d)", ErrSysModelNotEnvelope, len(envelope), 8)
	}
	if !bytes.Equal(envelope[0:4], []byte(SysModelSignedMagic)) {
		return nil, 0, fmt.Errorf("%w: bad magic %q", ErrSysModelNotEnvelope, envelope[0:4])
	}
	if !bytes.Equal(envelope[5:8], []byte{0, 0, 0}) {
		return nil, 0, fmt.Errorf("invalid SYNS reserved header bytes %x", envelope[5:8])
	}
	switch envelope[4] {
	case SysModelSignedVersion:
		if len(envelope) < SysModelSignedHeaderBytes {
			return nil, 0, fmt.Errorf("%w: truncated v1 envelope (%d bytes, want >= %d)", ErrSysModelNotEnvelope, len(envelope), SysModelSignedHeaderBytes)
		}
		payload := envelope[SysModelSignedHeaderBytes:]
		if !ed25519.Verify(pub, payload, envelope[8:72]) {
			return nil, 0, errors.New("invalid SYNS model signature")
		}
		if minEpoch > 0 {
			return nil, 0, fmt.Errorf("%w: v1 envelope has no epoch (epoch 0 < minEpoch %d)", ErrSysModelEpochRollback, minEpoch)
		}
		return payload, 0, nil
	case SysModelSignedVersion2:
		if len(envelope) < SysModelSignedV2HeaderBytes {
			return nil, 0, fmt.Errorf("%w: truncated v2 envelope (%d bytes, want >= %d)", ErrSysModelNotEnvelope, len(envelope), SysModelSignedV2HeaderBytes)
		}
		epoch := binary.LittleEndian.Uint64(envelope[8:16])
		payload := envelope[SysModelSignedV2HeaderBytes:]
		signedMsg := make([]byte, 16+len(payload))
		copy(signedMsg[:16], envelope[0:16])
		copy(signedMsg[16:], payload)
		if !ed25519.Verify(pub, signedMsg, envelope[16:80]) {
			return nil, 0, errors.New("invalid SYNS v2 model signature")
		}
		if epoch < minEpoch {
			return nil, 0, fmt.Errorf("%w: envelope epoch %d < required minimum epoch %d", ErrSysModelEpochRollback, epoch, minEpoch)
		}
		return payload, epoch, nil
	default:
		return nil, 0, fmt.Errorf("unsupported SYNS envelope version %d (want %d or %d)", envelope[4], SysModelSignedVersion, SysModelSignedVersion2)
	}
}

// SHA256Hex returns the lowercase hex SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// UnwrapSysModelPayload returns the inner raw or JSON model bytes, whether a
// signed envelope was stripped, and the SHA-256 hex digest of those inner bytes.
//
// When pub != nil the function is strict fail-closed: payload MUST be a valid
// SYNS envelope signed by pub. When pub == nil it operates in unsigned dev
// mode: a SYNS envelope is stripped (signed=true), anything else passes
// through unchanged (signed=false).
func UnwrapSysModelPayload(payload []byte, pub ed25519.PublicKey) (rawOrJSON []byte, signed bool, sha256Hex string, err error) {
	raw, signed, _, sha256Hex, err := UnwrapSysModelPayloadWithEpoch(payload, pub, 0)
	return raw, signed, sha256Hex, err
}

// UnwrapSysModelPayloadWithEpoch returns the inner raw or JSON model bytes,
// whether a signed envelope was stripped, the envelope epoch (0 for v1 or
// unsigned payloads), and the SHA-256 hex digest of those inner bytes.
//
// When pub != nil the function is strict fail-closed via
// VerifySysModelEnvelopeWithEpoch. When pub == nil it operates in unsigned dev
// mode, but minEpoch > 0 still requires a v2 envelope whose signed epoch is at
// least minEpoch (v1 and unsigned payloads are rejected).
func UnwrapSysModelPayloadWithEpoch(payload []byte, pub ed25519.PublicKey, minEpoch uint64) (rawOrJSON []byte, signed bool, epoch uint64, sha256Hex string, err error) {
	if pub != nil {
		raw, epoch, err := VerifySysModelEnvelopeWithEpoch(payload, pub, minEpoch)
		if err != nil {
			return nil, false, 0, "", fmt.Errorf("verify sys_model envelope: %w", err)
		}
		return raw, true, epoch, SHA256Hex(raw), nil
	}
	if IsSignedSysModelEnvelope(payload) {
		if !bytes.Equal(payload[5:8], []byte{0, 0, 0}) {
			return nil, false, 0, "", fmt.Errorf("invalid SYNS reserved header bytes %x", payload[5:8])
		}
		switch payload[4] {
		case SysModelSignedVersion:
			if minEpoch > 0 {
				return nil, false, 0, "", fmt.Errorf("%w: v1 envelope has no epoch (epoch 0 < minEpoch %d)", ErrSysModelEpochRollback, minEpoch)
			}
			raw := payload[SysModelSignedHeaderBytes:]
			return raw, true, 0, SHA256Hex(raw), nil
		case SysModelSignedVersion2:
			epoch := binary.LittleEndian.Uint64(payload[8:16])
			if epoch < minEpoch {
				return nil, false, 0, "", fmt.Errorf("%w: envelope epoch %d < required minimum epoch %d", ErrSysModelEpochRollback, epoch, minEpoch)
			}
			raw := payload[SysModelSignedV2HeaderBytes:]
			return raw, true, epoch, SHA256Hex(raw), nil
		default:
			return nil, false, 0, "", fmt.Errorf("unsupported SYNS envelope version %d (want %d or %d)", payload[4], SysModelSignedVersion, SysModelSignedVersion2)
		}
	}
	if minEpoch > 0 {
		return nil, false, 0, "", fmt.Errorf("%w: unsigned model payload has no epoch (minEpoch %d requires a signed v2 envelope)", ErrSysModelEpochRollback, minEpoch)
	}
	return payload, false, 0, SHA256Hex(payload), nil
}
