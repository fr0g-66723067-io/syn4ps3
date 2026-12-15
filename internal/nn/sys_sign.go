package nn

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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

// SysModelSignedHeaderBytes is the fixed envelope header size:
// [0:4] magic "SYNS", [4] version, [5:8] reserved, [8:72] Ed25519 signature.
const SysModelSignedHeaderBytes = 72

// ErrSysModelNotEnvelope reports that bytes lack the "SYNS" envelope header.
var ErrSysModelNotEnvelope = errors.New("nn: not a signed SYNS model envelope")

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

// IsSignedSysModelEnvelope reports whether b starts with the SYNS magic and
// is long enough to contain the fixed header.
func IsSignedSysModelEnvelope(b []byte) bool {
	return len(b) >= SysModelSignedHeaderBytes && bytes.Equal(b[0:4], []byte(SysModelSignedMagic))
}

// VerifySysModelEnvelope validates a SYNS envelope and its Ed25519 signature,
// returning the raw inner payload slice on success.
func VerifySysModelEnvelope(envelope []byte, pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d (want %d)", len(pub), ed25519.PublicKeySize)
	}
	if len(envelope) < SysModelSignedHeaderBytes {
		return nil, fmt.Errorf("%w: truncated envelope (%d bytes, want >= %d)", ErrSysModelNotEnvelope, len(envelope), SysModelSignedHeaderBytes)
	}
	if !bytes.Equal(envelope[0:4], []byte(SysModelSignedMagic)) {
		return nil, fmt.Errorf("%w: bad magic %q", ErrSysModelNotEnvelope, envelope[0:4])
	}
	if envelope[4] != SysModelSignedVersion {
		return nil, fmt.Errorf("unsupported SYNS envelope version %d (want %d)", envelope[4], SysModelSignedVersion)
	}
	if !bytes.Equal(envelope[5:8], []byte{0, 0, 0}) {
		return nil, fmt.Errorf("invalid SYNS reserved header bytes %x", envelope[5:8])
	}
	sig := envelope[8:72]
	payload := envelope[SysModelSignedHeaderBytes:]
	if !ed25519.Verify(pub, payload, sig) {
		return nil, errors.New("invalid SYNS model signature")
	}
	return payload, nil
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
	if pub != nil {
		raw, err := VerifySysModelEnvelope(payload, pub)
		if err != nil {
			return nil, false, "", fmt.Errorf("verify sys_model envelope: %w", err)
		}
		return raw, true, SHA256Hex(raw), nil
	}
	if IsSignedSysModelEnvelope(payload) {
		if payload[4] != SysModelSignedVersion {
			return nil, false, "", fmt.Errorf("unsupported SYNS envelope version %d (want %d)", payload[4], SysModelSignedVersion)
		}
		if !bytes.Equal(payload[5:8], []byte{0, 0, 0}) {
			return nil, false, "", fmt.Errorf("invalid SYNS reserved header bytes %x", payload[5:8])
		}
		raw := payload[SysModelSignedHeaderBytes:]
		return raw, true, SHA256Hex(raw), nil
	}
	return payload, false, SHA256Hex(payload), nil
}
