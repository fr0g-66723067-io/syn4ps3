package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// Populated at build time via -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "dev"
	commit  = "none"
)

func buildVersionInfo() (ver, rev string) {
	ver = version
	rev = commit
	if bi, ok := debug.ReadBuildInfo(); ok {
		if ver == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			ver = bi.Main.Version
		}
		if rev == "none" {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					if len(s.Value) > 12 {
						rev = s.Value[:12]
					} else {
						rev = s.Value
					}
					break
				}
			}
		}
	}
	return ver, rev
}

func cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	ver, rev := buildVersionInfo()
	if *asJSON {
		out := struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Commit  string `json:"commit"`
			Go      string `json:"go"`
			OS      string `json:"os"`
			Arch    string `json:"arch"`
		}{
			Name:    "syn4ps3",
			Version: ver,
			Commit:  rev,
			Go:      runtime.Version(),
			OS:      runtime.GOOS,
			Arch:    runtime.GOARCH,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	fmt.Printf("syn4ps3 %s (%s %s/%s %s)\n", ver, rev, runtime.GOOS, runtime.GOARCH, runtime.Version())
	return nil
}

// usageError wraps CLI flag/argument errors so main exits with status 2.
type usageError struct {
	err error
}

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func errUsage(format string, args ...any) error {
	return usageError{err: fmt.Errorf(format, args...)}
}

// parseFlags parses subcommand flags, mapping flag.ErrHelp to exit 0 and
// rejecting unknown flags or unexpected positional arguments with exit 2.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return usageError{err: err}
	}
	if fs.NArg() > 0 {
		return errUsage("%s: unexpected positional arguments: %v", fs.Name(), fs.Args())
	}
	return nil
}

// authKeyFlags binds the standard SipHash-2-4 secret key flags on a FlagSet.
type authKeyFlags struct {
	keyFile        *string
	keyHex         *string
	insecureDevKey *bool
}

func bindAuthKeyFlags(fs *flag.FlagSet) authKeyFlags {
	return authKeyFlags{
		keyFile:        fs.String("auth-key-file", "", "path to file containing 32-hex-char 128-bit SipHash-2-4 secret key (mode 0600 recommended)"),
		keyHex:         fs.String("auth-key", "", "32-hex-char 128-bit SipHash-2-4 secret key (discouraged: exposed in process argv; prefer --auth-key-file or SYN4PS3_AUTH_KEY)"),
		insecureDevKey: fs.Bool("insecure-dev-key", false, "opt in to built-in development SipHash key (local testing only; never use in production)"),
	}
}

// resolve loads and validates the 128-bit SipHash-2-4 key using strict precedence:
// --auth-key-file > SYN4PS3_AUTH_KEY > --auth-key > --insecure-dev-key (otherwise refuse).
func (f authKeyFlags) resolve() (uint64, uint64, error) {
	if *f.keyFile != "" {
		info, err := os.Stat(*f.keyFile)
		if err != nil {
			return 0, 0, fmt.Errorf("stat --auth-key-file %q: %w", *f.keyFile, err)
		}
		if !info.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("--auth-key-file %q must be a regular file", *f.keyFile)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(os.Stderr, "warning: --auth-key-file %q has overly permissive mode %04o (recommend 0600)\n", *f.keyFile, info.Mode().Perm())
		}
		file, err := os.Open(*f.keyFile)
		if err != nil {
			return 0, 0, fmt.Errorf("open --auth-key-file %q: %w", *f.keyFile, err)
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, 4096))
		if err != nil {
			return 0, 0, fmt.Errorf("read --auth-key-file %q: %w", *f.keyFile, err)
		}
		return wire.ParseHexKey128(strings.TrimSpace(string(raw)))
	}
	if envHex := strings.TrimSpace(os.Getenv("SYN4PS3_AUTH_KEY")); envHex != "" {
		return wire.ParseHexKey128(envHex)
	}
	if *f.keyHex != "" {
		fmt.Fprintln(os.Stderr, "warning: passing --auth-key on the command line exposes secrets in process listings; prefer --auth-key-file or SYN4PS3_AUTH_KEY")
		return wire.ParseHexKey128(strings.TrimSpace(*f.keyHex))
	}
	if *f.insecureDevKey {
		fmt.Fprintln(os.Stderr, "warning: using built-in insecure development SipHash key (--insecure-dev-key); do not use in production")
		return wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	}
	return 0, 0, fmt.Errorf("missing SipHash-2-4 auth key: supply --auth-key-file <path> or SYN4PS3_AUTH_KEY (or --insecure-dev-key for local testing)")
}

func parseIPv4Flag(name, raw string) (net.IP, error) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil || ip.To4() == nil {
		return nil, errUsage("%s: invalid IPv4 address %q", name, raw)
	}
	return ip.To4(), nil
}

func defaultSandboxDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "syn4ps3", "sandbox"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("--root is required when user home directory cannot be resolved")
	}
	return filepath.Join(home, ".local", "state", "syn4ps3", "sandbox"), nil
}
