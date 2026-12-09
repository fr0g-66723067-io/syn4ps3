package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestCLIExitCodesAndHelp(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no_args", nil, 2},
		{"help_flag", []string{"--help"}, 0},
		{"help_short", []string{"-h"}, 0},
		{"help_cmd", []string{"help"}, 0},
		{"version", []string{"version"}, 0},
		{"version_json", []string{"version", "--json"}, 0},
		{"version_extra_arg", []string{"version", "extra"}, 2},
		{"subcmd_help", []string{"verify", "-h"}, 0},
		{"unknown_cmd", []string{"not-a-command"}, 2},
		{"verify_json", []string{"verify", "--json"}, 0},
		{"send_missing_flags", []string{"send"}, 2},
		{"v2_send_bad_model", []string{"v2-send", "--model-id", "99"}, 2},
		{"mcp_serve_missing_nodes", []string{"mcp-serve"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tc.args); got != tc.want {
				t.Fatalf("run(%v) = %d, want %d", tc.args, got, tc.want)
			}
		})
	}
}

func TestAuthKeyResolutionPrecedence(t *testing.T) {
	t.Setenv("SYN4PS3_AUTH_KEY", "")

	// 1. No key and no --insecure-dev-key -> refuse.
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	af := bindAuthKeyFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := af.resolve(); err == nil {
		t.Fatalf("expected refusal when no key source is configured")
	}

	// 2. --insecure-dev-key succeeds with default key.
	fs2 := flag.NewFlagSet("test", flag.ContinueOnError)
	af2 := bindAuthKeyFlags(fs2)
	_ = fs2.Parse([]string{"--insecure-dev-key"})
	k0, k1, err := af2.resolve()
	if err != nil {
		t.Fatalf("insecure-dev-key failed: %v", err)
	}
	dk0, dk1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if k0 != dk0 || k1 != dk1 {
		t.Fatalf("insecure-dev-key mismatch")
	}

	// 3. --auth-key-file takes precedence over SYN4PS3_AUTH_KEY and --auth-key.
	keyFile := filepath.Join(t.TempDir(), "key.hex")
	fileKeyHex := "11112222333344445555666677778888"
	if err := os.WriteFile(keyFile, []byte(fileKeyHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYN4PS3_AUTH_KEY", "aaaaaaaabbbbbbbbccccccccdddddddd")
	fs3 := flag.NewFlagSet("test", flag.ContinueOnError)
	af3 := bindAuthKeyFlags(fs3)
	_ = fs3.Parse([]string{"--auth-key-file", keyFile, "--auth-key", wire.DefaultSipHashKeyHex})
	fk0, fk1, err := af3.resolve()
	if err != nil {
		t.Fatalf("auth-key-file failed: %v", err)
	}
	wk0, wk1, _ := wire.ParseHexKey128(fileKeyHex)
	if fk0 != wk0 || fk1 != wk1 {
		t.Fatalf("expected file key to take precedence")
	}

	// 4. All-zero key file is rejected.
	zeroFile := filepath.Join(t.TempDir(), "zero.hex")
	if err := os.WriteFile(zeroFile, []byte("00000000000000000000000000000000"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs4 := flag.NewFlagSet("test", flag.ContinueOnError)
	af4 := bindAuthKeyFlags(fs4)
	_ = fs4.Parse([]string{"--auth-key-file", zeroFile})
	if _, _, err := af4.resolve(); err == nil {
		t.Fatalf("expected all-zero key to be rejected")
	}
}
