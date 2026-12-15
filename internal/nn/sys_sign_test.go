package nn

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestSysModelSignKeypairFiles(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "sys_priv.hex")
	pubPath := filepath.Join(dir, "sys_pub.hex")

	pub, err := WriteEd25519KeypairFiles(privPath, pubPath)
	if err != nil {
		t.Fatalf("WriteEd25519KeypairFiles: %v", err)
	}

	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key permissions = %o, want 600", info.Mode().Perm())
	}
	pinfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatalf("stat public key: %v", err)
	}
	if pinfo.Mode().Perm() != 0o644 {
		t.Fatalf("public key permissions = %o, want 644", pinfo.Mode().Perm())
	}

	loadedPub, err := LoadEd25519PublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadEd25519PublicKey(file): %v", err)
	}
	loadedPriv, err := LoadEd25519PrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadEd25519PrivateKey(file): %v", err)
	}
	if !bytes.Equal(loadedPub, pub) {
		t.Fatalf("loaded public key mismatch")
	}
	if !bytes.Equal(loadedPriv.Public().(ed25519.PublicKey), pub) {
		t.Fatalf("loaded private key does not match public key")
	}

	// Hex-direct loading (no such file) must match the file contents.
	pubHex := hex.EncodeToString(pub)
	fromHex, err := LoadEd25519PublicKey(pubHex)
	if err != nil {
		t.Fatalf("LoadEd25519PublicKey(hex): %v", err)
	}
	if !bytes.Equal(fromHex, pub) {
		t.Fatalf("hex public key mismatch")
	}
	privFromHex, err := LoadEd25519PrivateKey(hex.EncodeToString(loadedPriv))
	if err != nil {
		t.Fatalf("LoadEd25519PrivateKey(hex): %v", err)
	}
	if !bytes.Equal(privFromHex, loadedPriv) {
		t.Fatalf("hex private key mismatch")
	}
	// 32-byte seed hex also expands to the same key.
	seedKey, err := ParseEd25519PrivateKeyHex(hex.EncodeToString(loadedPriv.Seed()))
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKeyHex(seed): %v", err)
	}
	if !bytes.Equal(seedKey, loadedPriv) {
		t.Fatalf("seed-derived private key mismatch")
	}
	// Whitespace around hex is tolerated.
	if _, err := ParseEd25519PublicKeyHex("  " + pubHex + "\n"); err != nil {
		t.Fatalf("ParseEd25519PublicKeyHex with whitespace: %v", err)
	}
}

func TestSysModelSignVerifyRoundTrip(t *testing.T) {
	pub, priv, err := GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	raw := make([]byte, 2928)
	for i := range raw {
		raw[i] = byte((i*31 + 7) & 0xff)
	}

	env, err := SignSysModelRaw(raw, priv)
	if err != nil {
		t.Fatalf("SignSysModelRaw: %v", err)
	}
	if len(env) != SysModelSignedHeaderBytes+len(raw) {
		t.Fatalf("envelope len = %d, want %d", len(env), SysModelSignedHeaderBytes+len(raw))
	}
	if !IsSignedSysModelEnvelope(env) {
		t.Fatalf("IsSignedSysModelEnvelope = false, want true")
	}
	if IsSignedSysModelEnvelope(raw) {
		t.Fatalf("raw payload misidentified as signed envelope")
	}
	if string(env[0:4]) != SysModelSignedMagic || env[4] != SysModelSignedVersion {
		t.Fatalf("bad envelope header: magic=%q ver=%d", env[0:4], env[4])
	}
	if !bytes.Equal(env[5:8], []byte{0, 0, 0}) {
		t.Fatalf("reserved bytes not zero: %x", env[5:8])
	}

	got, err := VerifySysModelEnvelope(env, pub)
	if err != nil {
		t.Fatalf("VerifySysModelEnvelope: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("unwrapped payload mismatch")
	}
}

func TestSysModelSignTamperRejected(t *testing.T) {
	pub, priv, err := GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	raw := bytes.Repeat([]byte{0x5a, 0xa5}, 1464) // 2928 bytes
	env, err := SignSysModelRaw(raw, priv)
	if err != nil {
		t.Fatalf("SignSysModelRaw: %v", err)
	}

	// 1-bit tamper in payload.
	tamperedPayload := append([]byte(nil), env...)
	tamperedPayload[len(tamperedPayload)-1] ^= 0x01
	if _, err := VerifySysModelEnvelope(tamperedPayload, pub); err == nil {
		t.Fatalf("1-bit payload tamper accepted")
	}

	// 1-bit tamper in signature.
	tamperedSig := append([]byte(nil), env...)
	tamperedSig[8] ^= 0x01
	if _, err := VerifySysModelEnvelope(tamperedSig, pub); err == nil {
		t.Fatalf("1-bit signature tamper accepted")
	}

	// Wrong version.
	badVer := append([]byte(nil), env...)
	badVer[4] = SysModelSignedVersion + 1
	if _, err := VerifySysModelEnvelope(badVer, pub); err == nil {
		t.Fatalf("bad version accepted")
	}

	// Truncated envelope.
	if _, err := VerifySysModelEnvelope(env[:SysModelSignedHeaderBytes-1], pub); err == nil {
		t.Fatalf("truncated envelope accepted")
	}
}

func TestSysModelSignWrongPublicKey(t *testing.T) {
	_, priv, err := GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	otherPub, _, err := GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair(other): %v", err)
	}
	raw := make([]byte, 2928)
	for i := range raw {
		raw[i] = byte(i)
	}
	env, err := SignSysModelRaw(raw, priv)
	if err != nil {
		t.Fatalf("SignSysModelRaw: %v", err)
	}
	if _, err := VerifySysModelEnvelope(env, otherPub); err == nil {
		t.Fatalf("verification with wrong public key accepted")
	}
}

func TestSysModelSignUnwrapFailClosed(t *testing.T) {
	pub, priv, err := GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	raw := make([]byte, 2928)
	for i := range raw {
		raw[i] = byte(i ^ 0x3c)
	}
	if _, _, _, err := UnwrapSysModelPayload(raw, pub); err == nil {
		t.Fatalf("fail-closed mode accepted unsigned payload")
	}
	jsonPayload := []byte(`{"w1":[],"shift1":8}`)
	if _, _, _, err := UnwrapSysModelPayload(jsonPayload, pub); err == nil {
		t.Fatalf("fail-closed mode accepted unsigned JSON payload")
	}

	env, err := SignSysModelRaw(raw, priv)
	if err != nil {
		t.Fatalf("SignSysModelRaw: %v", err)
	}
	got, signed, sum, err := UnwrapSysModelPayload(env, pub)
	if err != nil {
		t.Fatalf("UnwrapSysModelPayload(signed, pub): %v", err)
	}
	if !signed {
		t.Fatalf("signed = false, want true")
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("unwrapped payload mismatch")
	}
	if sum != SHA256Hex(raw) {
		t.Fatalf("sha256Hex = %s, want %s", sum, SHA256Hex(raw))
	}

	// Tampered envelope must fail closed.
	tampered := append([]byte(nil), env...)
	tampered[100] ^= 0x80
	if _, _, _, err := UnwrapSysModelPayload(tampered, pub); err == nil {
		t.Fatalf("fail-closed mode accepted tampered envelope")
	}
}

func TestSysModelSignUnwrapDevMode(t *testing.T) {
	_, priv, err := GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	raw := make([]byte, 2928)
	for i := range raw {
		raw[i] = byte(i*3 + 1)
	}

	// Unsigned pass-through in dev mode.
	got, signed, sum, err := UnwrapSysModelPayload(raw, nil)
	if err != nil {
		t.Fatalf("UnwrapSysModelPayload(unsigned, nil): %v", err)
	}
	if signed {
		t.Fatalf("signed = true for unsigned payload")
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("dev unsigned payload mutated")
	}
	if sum != SHA256Hex(raw) {
		t.Fatalf("sha256Hex = %s, want %s", sum, SHA256Hex(raw))
	}

	// Signed envelope unwraps to the same inner bytes and digest.
	env, err := SignSysModelRaw(raw, priv)
	if err != nil {
		t.Fatalf("SignSysModelRaw: %v", err)
	}
	got2, signed2, sum2, err := UnwrapSysModelPayload(env, nil)
	if err != nil {
		t.Fatalf("UnwrapSysModelPayload(signed, nil): %v", err)
	}
	if !signed2 {
		t.Fatalf("signed = false for signed envelope in dev mode")
	}
	if !bytes.Equal(got2, raw) {
		t.Fatalf("dev signed payload mismatch")
	}
	if sum2 != sum {
		t.Fatalf("digest differs between raw and enveloped form: %s vs %s", sum2, sum)
	}

	// JSON payload pass-through in dev mode.
	j := []byte(`{"model":"v2"}`)
	gotJ, signedJ, sumJ, err := UnwrapSysModelPayload(j, nil)
	if err != nil {
		t.Fatalf("UnwrapSysModelPayload(json, nil): %v", err)
	}
	if signedJ || !bytes.Equal(gotJ, j) || sumJ != SHA256Hex(j) {
		t.Fatalf("dev JSON pass-through mismatch")
	}
}
