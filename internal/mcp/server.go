package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/swarm"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

const (
	defaultMaxLineBytes  = 4 * 1024 * 1024 // 4 MiB
	defaultMaxConcurrent = 8
	defaultSysPinDir     = "/sys/fs/bpf/syn4ps3_sys"
	defaultSysXDPPinDir  = "/sys/fs/bpf/syn4ps3_v2"
	sysBPFPinRoot        = "/sys/fs/bpf/"
)

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
}

// ServerOptions configures MCP server security policy, versioning, and concurrency limits.
type ServerOptions struct {
	Version        string
	AllowMutations bool
	AllowedTools   []string  // optional explicit tool allowlist
	AuditLog       io.Writer // structured JSON audit log sink (defaults to os.Stderr)
	MaxLineBytes   int
	MaxConcurrent  int
	RequireInit    bool   // if true, reject tools/list and tools/call until initialize completes
	SysPinDir      string // pinned sys tracer map directory (default /sys/fs/bpf/syn4ps3_sys)
}

// sysHooks wraps the pinned sys tracer BPF operations so tests can exercise the
// MCP tools without root or live pinned maps.
type sysHooks struct {
	readStats           func(pinDir string) (bpf.SysStats, error)
	readProcs           func(pinDir string) ([]bpf.SysProcEntry, error)
	readCtrl            func(pinDir string, modelID uint8) (bpf.SysCtrl, error)
	setCtrl             func(pinDir string, modelID uint8, ctrl bpf.SysCtrl) error
	listAllowlist       func(pinDir string) (bpf.SysAllowlistSnapshot, error)
	addAllowPID         func(pinDir string, pid uint32) error
	delAllowPID         func(pinDir string, pid uint32) error
	addAllowCgroup      func(pinDir string, cgid uint64) error
	delAllowCgroup      func(pinDir string, cgid uint64) error
	addAllowComm        func(pinDir string, comm string) error
	delAllowComm        func(pinDir string, comm string) error
	addAllowInode       func(pinDir string, key bpf.SysInodeKey) error
	delAllowInode       func(pinDir string, key bpf.SysInodeKey) error
	resolveBinaryInode  func(path string) (bpf.SysInodeKey, error)
	listSuspectPeers    func(sysPinDir string) ([]bpf.SysSuspectPeerEntry, error)
	addSuspectPeer      func(sysPinDir string, ip netip.Addr, score uint32, ttl time.Duration) error
	removeSuspectPeer   func(sysPinDir string, ip netip.Addr) error
	listXDPQuarantine   func(xdpPinDir string) ([]bpf.XDPQuarantineEntry, error)
	quarantineXDPPeer   func(xdpPinDir string, ip net.IP, pred uint8, conf uint8) error
	unquarantineXDPPeer func(xdpPinDir string, ip netip.Addr) error
	listCgroupPolicies  func(pinDir string) ([]bpf.SysCgroupPolicyEntry, error)
	setCgroupPolicy     func(pinDir string, cgroupID uint64, pol bpf.SysCgroupPolicy) error
	removeCgroupPolicy  func(pinDir string, cgroupID uint64) error
	resolveCgroupID     func(spec string) (uint64, error)
}

func defaultSysHooks() sysHooks {
	return sysHooks{
		readStats:           bpf.ReadSysStatsPinned,
		readProcs:           bpf.ReadSysProcsPinned,
		readCtrl:            bpf.ReadSysCtrlPinned,
		setCtrl:             bpf.SetSysCtrlPinned,
		listAllowlist:       bpf.ListSysAllowlistPinned,
		addAllowPID:         bpf.AddSysAllowPIDPinned,
		delAllowPID:         bpf.DelSysAllowPIDPinned,
		addAllowCgroup:      bpf.AddSysAllowCgroupPinned,
		delAllowCgroup:      bpf.DelSysAllowCgroupPinned,
		addAllowComm:        bpf.AddSysAllowCommPinned,
		delAllowComm:        bpf.DelSysAllowCommPinned,
		addAllowInode:       bpf.AddSysAllowInodePinned,
		delAllowInode:       bpf.DelSysAllowInodePinned,
		resolveBinaryInode:  bpf.ResolveBinaryInode,
		listSuspectPeers:    bpf.ListSuspectPeersPinned,
		addSuspectPeer:      bpf.AddSuspectPeerPinned,
		removeSuspectPeer:   bpf.RemoveSuspectPeerPinned,
		listXDPQuarantine:   bpf.ListQuarantinedXDPPeersPinned,
		quarantineXDPPeer:   bpf.QuarantineXDPPeerFromSysPinned,
		unquarantineXDPPeer: bpf.UnquarantineXDPPeerPinned,
		listCgroupPolicies:  bpf.ListCgroupPoliciesPinned,
		setCgroupPolicy:     bpf.SetCgroupPolicyPinned,
		removeCgroupPolicy:  bpf.RemoveCgroupPolicyPinned,
		resolveCgroupID:     resolveSysCgroupSpec,
	}
}

// resolveSysCgroupSpec accepts a numeric cgroup ID or a /sys/fs/cgroup/... path.
func resolveSysCgroupSpec(spec string) (uint64, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, fmt.Errorf("empty cgroup spec")
	}
	if strings.HasPrefix(spec, "/") {
		return bpf.ResolveCgroupID(spec)
	}
	v, err := strconv.ParseUint(spec, 0, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid cgroup id/path %q (want uint64 or /sys/fs/cgroup/... path)", spec)
	}
	return v, nil
}

// Server exposes the syn4ps3 XDP neural swarm to any LLM via MCP JSON-RPC 2.0 over stdio.
// By default, mutating tools (FS writes, KV puts/dels, lock acquire/release, plugin load/unload,
// model adaptation, blob sync, raw latent dispatch) are blocked unless AllowMutations is enabled
// or explicitly named in AllowedTools.
type Server struct {
	coord          *swarm.Coordinator
	version        string
	allowMutations bool
	allowedTools   map[string]bool
	auditLog       io.Writer
	maxLineBytes   int
	maxConcurrent  int
	requireInit    bool
	sysPinDir      string
	sys            sysHooks

	initialized atomic.Bool
	writeMu     sync.Mutex
	auditMu     sync.Mutex
}

// NewServer constructs an MCP Server with safe defaults (read-only mode, stderr audit logging).
func NewServer(coord *swarm.Coordinator) *Server {
	return NewServerWithOptions(coord, ServerOptions{})
}

// NewServerWithOptions constructs an MCP Server with explicit policy and runtime options.
func NewServerWithOptions(coord *swarm.Coordinator, opts ServerOptions) *Server {
	ver := opts.Version
	if ver == "" {
		ver = "dev"
	}
	maxLine := opts.MaxLineBytes
	if maxLine <= 0 {
		maxLine = defaultMaxLineBytes
	}
	maxConc := opts.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrent
	}
	audit := opts.AuditLog
	if audit == nil {
		audit = os.Stderr
	}
	sysPinDir := opts.SysPinDir
	if sysPinDir == "" {
		sysPinDir = defaultSysPinDir
	}
	var allowed map[string]bool
	if len(opts.AllowedTools) > 0 {
		allowed = make(map[string]bool, len(opts.AllowedTools))
		for _, t := range opts.AllowedTools {
			t = strings.TrimSpace(t)
			if t != "" {
				allowed[t] = true
			}
		}
	}
	return &Server{
		coord:          coord,
		version:        ver,
		allowMutations: opts.AllowMutations,
		allowedTools:   allowed,
		auditLog:       audit,
		maxLineBytes:   maxLine,
		maxConcurrent:  maxConc,
		requireInit:    opts.RequireInit,
		sysPinDir:      sysPinDir,
		sys:            defaultSysHooks(),
	}
}

type invalidParamsError struct {
	msg string
}

func (e invalidParamsError) Error() string { return e.msg }

func errInvalidParams(format string, args ...any) error {
	return invalidParamsError{msg: fmt.Sprintf(format, args...)}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

var nullJSON = json.RawMessage("null")

// ServeStdio reads newline-delimited JSON-RPC 2.0 MCP requests from r and writes responses to w.
func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	return s.ServeStdioContext(context.Background(), r, w)
}

// ServeStdioContext serves MCP requests until EOF or ctx cancellation, dispatching
// tool calls concurrently (up to MaxConcurrent) with serialized JSON-RPC writes.
func (s *Server) ServeStdioContext(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	enc := json.NewEncoder(w)
	sem := make(chan struct{}, s.maxConcurrent)
	var wg sync.WaitGroup
	defer wg.Wait()

	writeResp := func(resp rpcResponse) error {
		if len(resp.ID) == 0 {
			resp.ID = nullJSON
		}
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		return enc.Encode(resp)
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, oversized, err := readLineBounded(br, s.maxLineBytes)
		if oversized {
			if werr := writeResp(rpcResponse{
				JSONRPC: "2.0",
				ID:      nullJSON,
				Error:   &rpcError{Code: -32600, Message: fmt.Sprintf("request exceeds max line size (%d bytes)", s.maxLineBytes)},
			}); werr != nil {
				return werr
			}
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		// Inspect raw JSON keys to distinguish omitted "id" (notification) from explicit "id": null.
		var rawMap map[string]json.RawMessage
		if uerr := json.Unmarshal(trimmed, &rawMap); uerr != nil {
			if werr := writeResp(rpcResponse{
				JSONRPC: "2.0",
				ID:      nullJSON,
				Error:   &rpcError{Code: -32700, Message: fmt.Sprintf("parse error: %v", uerr)},
			}); werr != nil {
				return werr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		var req rpcRequest
		if uerr := json.Unmarshal(trimmed, &req); uerr != nil {
			if werr := writeResp(rpcResponse{
				JSONRPC: "2.0",
				ID:      nullJSON,
				Error:   &rpcError{Code: -32700, Message: fmt.Sprintf("parse error: %v", uerr)},
			}); werr != nil {
				return werr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		rawID, hasID := rawMap["id"]
		idTrimmed := bytes.TrimSpace(rawID)

		if req.JSONRPC != "2.0" || req.Method == "" {
			if hasID {
				respID := idTrimmed
				if len(respID) == 0 {
					respID = nullJSON
				}
				if werr := writeResp(rpcResponse{
					JSONRPC: "2.0",
					ID:      respID,
					Error:   &rpcError{Code: -32600, Message: "invalid request: jsonrpc must be \"2.0\" and method non-empty"},
				}); werr != nil {
					return werr
				}
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}

		// Notifications omit "id". Explicit "id": null is invalid per MCP/JSON-RPC 2.0.
		if !hasID {
			s.handleNotification(req)
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		if bytes.Equal(idTrimmed, nullJSON) {
			if werr := writeResp(rpcResponse{
				JSONRPC: "2.0",
				ID:      nullJSON,
				Error:   &rpcError{Code: -32600, Message: "invalid request: id must not be null"},
			}); werr != nil {
				return werr
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		req.ID = idTrimmed

		// Lifecycle methods run synchronously so initialize state is visible to subsequent requests.
		if req.Method == "initialize" || req.Method == "ping" || req.Method == "tools/list" {
			resp := s.handleRequestSafe(req)
			if werr := writeResp(resp); werr != nil {
				return werr
			}
		} else {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			wg.Add(1)
			go func(r rpcRequest) {
				defer wg.Done()
				defer func() { <-sem }()
				resp := s.handleRequestSafe(r)
				_ = writeResp(resp)
			}(req)
		}

		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func readLineBounded(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				// Drain remainder of oversized line so framing recovers cleanly.
				for isPrefix && err == nil {
					_, isPrefix, err = br.ReadLine()
				}
				return nil, true, nil
			}
			buf = append(buf, frag...)
		}
		if err != nil {
			return buf, false, err
		}
		if !isPrefix {
			return buf, false, nil
		}
	}
}

func (s *Server) handleNotification(req rpcRequest) {
	switch req.Method {
	case "notifications/initialized":
		s.initialized.Store(true)
	case "notifications/cancelled":
		s.writeAudit("notification", req.Method, "cancelled", 0, nil)
	}
}

func (s *Server) handleRequestSafe(req rpcRequest) (resp rpcResponse) {
	defer func() {
		if r := recover(); r != nil {
			s.writeAudit("panic", req.Method, "recovered", 0, fmt.Errorf("%v", r))
			resp = rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32603, Message: fmt.Sprintf("internal error: %v", r)},
			}
		}
	}()
	return s.handleRequest(req)
}

func (s *Server) writeAudit(kind, target, status string, dur time.Duration, err error) {
	if s.auditLog == nil {
		return
	}
	rec := map[string]any{
		"ts":     time.Now().UTC().Format(time.RFC3339Nano),
		"kind":   kind,
		"target": target,
		"status": status,
		"dur_us": dur.Microseconds(),
	}
	if err != nil {
		rec["error"] = err.Error()
	}
	raw, merr := json.Marshal(rec)
	if merr != nil {
		return
	}
	s.auditMu.Lock()
	_, _ = s.auditLog.Write(append(raw, '\n'))
	s.auditMu.Unlock()
}

func (s *Server) handleRequest(req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		protoVer := "2024-11-05"
		if len(bytes.TrimSpace(req.Params)) > 0 {
			var ip struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if err := json.Unmarshal(req.Params, &ip); err == nil && supportedProtocolVersions[ip.ProtocolVersion] {
				protoVer = ip.ProtocolVersion
			}
		}
		s.initialized.Store(true)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "syn4ps3-xdp-swarm",
					"version": s.version,
				},
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		if s.requireInit && !s.initialized.Load() {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32002, Message: "server not initialized"},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.filteredToolSpecs()},
		}

	case "tools/call":
		if s.requireInit && !s.initialized.Load() {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32002, Message: "server not initialized"},
			}
		}
		if s.coord == nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32603, Message: "coordinator not configured"},
			}
		}
		var p toolCallParams
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("invalid params: %v", err)},
			}
		}
		start := time.Now()
		payload, err := s.callTool(p.Name, p.Arguments)
		dur := time.Since(start)
		if err != nil {
			s.writeAudit("tool", p.Name, "error", dur, err)
			var ipErr invalidParamsError
			if errors.As(err, &ipErr) {
				return rpcResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Error:   &rpcError{Code: -32602, Message: ipErr.Error()},
				}
			}
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
				},
			}
		}
		raw, merr := json.Marshal(payload)
		if merr != nil {
			s.writeAudit("tool", p.Name, "marshal_error", dur, merr)
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32603, Message: fmt.Sprintf("marshal tool result: %v", merr)},
			}
		}
		s.writeAudit("tool", p.Name, "ok", dur, nil)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(raw)}},
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func isAlwaysMutatingTool(name string) bool {
	switch name {
	case "swarm_dispatch_latent", "swarm_plugin_load", "swarm_plugin_unload", "swarm_adapt", "swarm_blob_sync", "sys_policy_set":
		return true
	default:
		return false
	}
}

func (s *Server) toolPermitted(name string, isMutatingOp bool) error {
	if s.allowedTools != nil && !s.allowedTools[name] {
		return fmt.Errorf("tool %q is not in the configured --tools allowlist", name)
	}
	if isMutatingOp && !s.allowMutations {
		// Explicitly allowing a mutating tool via --tools also permits it; otherwise require --allow-mutations.
		if s.allowedTools == nil || !s.allowedTools[name] {
			return fmt.Errorf("mutating operation on %q blocked in default read-only mode (restart mcp-serve with --allow-mutations or --tools)", name)
		}
	}
	return nil
}

func (s *Server) filteredToolSpecs() []toolSpec {
	all := s.toolSpecs()
	out := make([]toolSpec, 0, len(all))
	for _, spec := range all {
		if s.allowedTools != nil && !s.allowedTools[spec.Name] {
			continue
		}
		if !s.allowMutations && isAlwaysMutatingTool(spec.Name) && (s.allowedTools == nil || !s.allowedTools[spec.Name]) {
			continue
		}
		out = append(out, spec)
	}
	return out
}

func (s *Server) toolSpecs() []toolSpec {
	return []toolSpec{
		{
			Name:        "swarm_ping",
			Description: "Wire-speed XDP liveness ping across swarm nodes (answered directly in kernel XDP_TX).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "swarm_dispatch_latent",
			Description: "Dispatch a raw 64-D int8 latent intent vector (or named action) + binary operand across swarm nodes via SipHash-2-4 authenticated XDP OP_SWARM_INTENT.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"nodes":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"action":     map[string]any{"type": "string", "description": "optional action name (noop_heartbeat, fs_stat, fs_write, fs_read, fs_list, sys_metrics, net_policy, kv_state) used if latent_vec omitted"},
					"latent_vec": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional raw 64-element int8 latent embedding"},
					"key":        map[string]any{"type": "string"},
					"value":      map[string]any{"type": "string"},
					"subop":      map[string]any{"type": "integer"},
					"model_id":   map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "swarm_fs_op",
			Description: "Execute sandboxed filesystem operations (write, read, stat, list) across swarm nodes using pure binary latent vectors over XDP.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"op"},
				"properties": map[string]any{
					"nodes":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"op":      map[string]any{"type": "string", "enum": []string{"write", "read", "stat", "list"}},
					"path":    map[string]any{"type": "string"},
					"content": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "swarm_sys_metrics",
			Description: "Harvest Linux kernel telemetry quantized into 64-D int8 latent vectors from swarm nodes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "swarm_kv",
			Description: "Put, get, delete, or check cluster digest of replicated binary KV state across swarm nodes via XDP latent routing and peer-to-peer SYNK replication.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"op"},
				"properties": map[string]any{
					"nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"op":    map[string]any{"type": "string", "enum": []string{"get", "put", "del", "digest"}},
					"key":   map[string]any{"type": "string"},
					"value": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "swarm_latent_relay",
			Description: "Zero-human-language model-to-model relay: reads source_node's quantized int8[64] state vector and pipes it directly into target_node's XDP 3-layer MLP.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"source_node", "target_node"},
				"properties": map[string]any{
					"source_node":   map[string]any{"type": "string"},
					"target_node":   map[string]any{"type": "string"},
					"source_action": map[string]any{"type": "string", "default": "sys_metrics"},
					"path":          map[string]any{"type": "string"},
					"target_model":  map[string]any{"type": "integer", "default": 1},
				},
			},
		},
		{
			Name:        "swarm_plugin_load",
			Description: "Dynamically load and hot-plug an eBPF XDP kernel module (mod_entropy_probe, mod_xor_cipher, mod_pattern_guard, mod_latency_beacon) into v2_plugins[slot] on target node(s) without restarting XDP, with optional autonomous threshold adaptation.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"slot", "module"},
				"properties": map[string]any{
					"nodes":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"slot":         map[string]any{"type": "integer", "minimum": 0, "maximum": 7},
					"module":       map[string]any{"type": "string", "enum": []string{"mod_entropy_probe", "mod_xor_cipher", "mod_pattern_guard", "mod_latency_beacon"}},
					"param0":       map[string]any{"type": "integer"},
					"param1":       map[string]any{"type": "integer"},
					"param2":       map[string]any{"type": "integer", "description": "optional secondary parameter (e.g. second 4-byte DPI signature in mod_pattern_guard)"},
					"adapt_thresh": map[string]any{"type": "integer", "description": "optional anomaly hit threshold for autonomous in-kernel conf_threshold tightening"},
					"adapt_step":   map[string]any{"type": "integer", "description": "optional conf_threshold increment per kernel adaptation event"},
				},
			},
		},
		{
			Name:        "swarm_plugin_unload",
			Description: "Dynamically unload an eBPF XDP kernel module from v2_plugins[slot] on target node(s).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"slot"},
				"properties": map[string]any{
					"nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"slot":  map[string]any{"type": "integer", "minimum": 0, "maximum": 7},
				},
			},
		},
		{
			Name:        "swarm_plugin_exec",
			Description: "Execute a hot-plugged eBPF XDP kernel module in slot (0..7) directly in the datapath via SipHash-authenticated OP_PLUGIN_EXEC.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"slot"},
				"properties": map[string]any{
					"nodes":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"slot":        map[string]any{"type": "integer", "minimum": 0, "maximum": 7},
					"payload":     map[string]any{"type": "string", "description": "UTF-8 payload bytes (used if payload_hex omitted)"},
					"payload_hex": map[string]any{"type": "string", "description": "hex-encoded binary payload (up to 176 bytes)"},
				},
			},
		},
		{
			Name:        "swarm_lock",
			Description: "Acquire, release, or inspect a distributed quorum lease lock with monotonic fencing tokens across the swarm binary SYNK peer mesh.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"op", "lock"},
				"properties": map[string]any{
					"nodes":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"op":     map[string]any{"type": "string", "enum": []string{"acquire", "release", "status"}},
					"lock":   map[string]any{"type": "string"},
					"ttl_ms": map[string]any{"type": "integer", "default": 5000},
					"token":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "swarm_plugin_telemetry",
			Description: "Read live in-kernel plugin telemetry (hits, anomaly_hits, EWMA score, kernel adapt_events) and active model state (active_slot, conf_threshold, micro_updates) from swarm nodes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"nodes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "swarm_adapt",
			Description: "Configure in-kernel plugin-to-model adaptation thresholds (mode=config) or execute a distributed-lock-coordinated atomic double-buffered online micro-update (mode=apply).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"nodes":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"mode":         map[string]any{"type": "string", "enum": []string{"config", "apply"}, "default": "apply"},
					"slot":         map[string]any{"type": "integer", "minimum": 0, "maximum": 7},
					"adapt_thresh": map[string]any{"type": "integer"},
					"adapt_step":   map[string]any{"type": "integer"},
					"target_class": map[string]any{"type": "integer", "minimum": 0, "maximum": 7},
					"bias_delta":   map[string]any{"type": "integer"},
					"conf_step":    map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "swarm_kernel_forward",
			Description: "Zero-copy XDP-to-XDP 2-node neural inference: SourceNode runs its 3-layer MLP in XDP and forwards the 64-D quantized tensor directly to TargetNode's XDP hook without crossing userspace on either node.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"source_node", "target_node"},
				"properties": map[string]any{
					"source_node":  map[string]any{"type": "string"},
					"target_node":  map[string]any{"type": "string"},
					"peer_slot":    map[string]any{"type": "integer", "minimum": 0, "maximum": 7, "default": 0},
					"source_model": map[string]any{"type": "integer", "default": 0},
					"target_model": map[string]any{"type": "integer", "default": 1},
					"action":       map[string]any{"type": "string", "default": "sys_metrics"},
					"latent_vec":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
				},
			},
		},
		{
			Name:        "swarm_blob_sync",
			Description: "Stream a multi-KB binary blob (sandboxed file), live 2,928-byte quantized v2_model, or 2,928-byte sys_model from source_node to all peer nodes over SipHash-signed chunked SYNK frames, atomically hot-swapping received models.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"source_node", "kind"},
				"properties": map[string]any{
					"source_node": map[string]any{"type": "string"},
					"kind":        map[string]any{"type": "string", "enum": []string{"model", "file", "sys_model"}},
					"model_id":    map[string]any{"type": "integer", "default": 0},
					"path":        map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "sys_stats",
			Description: "Read live host/kernel-event behavioral tracer counters and enforcement state from the pinned sys BPF maps.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pin_dir": map[string]any{"type": "string", "description": "optional; must match the server-configured sys pin directory"},
				},
			},
		},
		{
			Name:        "sys_procs",
			Description: "List live tracked processes from the pinned sys behavioral tracer process map.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 256, "default": 50},
					"pin_dir": map[string]any{"type": "string", "description": "optional; must match the server-configured sys pin directory"},
				},
			},
		},
		{
			Name:        "sys_policy_set",
			Description: "Update the pinned sys tracer control policy (enforcement mode, policy mask, confidence threshold, evaluation stride).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"model_id":       map[string]any{"type": "integer", "minimum": 0, "default": 0},
					"enforce_mode":   map[string]any{"type": "string", "enum": []string{"audit", "lsm", "sigstop", "sigkill", "signal-stop", "signal-kill"}},
					"policy_mask":    map[string]any{"type": "integer", "minimum": 0},
					"conf_threshold": map[string]any{"type": "integer", "minimum": 0, "maximum": 255},
					"eval_stride":    map[string]any{"type": "integer", "minimum": 1, "maximum": 255},
					"pin_dir":        map[string]any{"type": "string", "description": "optional; must match the server-configured sys pin directory"},
				},
			},
		},
		{
			Name:        "sys_allowlist",
			Description: "List or modify the pinned sys tracer allowlist (PIDs, cgroup IDs, process comms, binary paths, or dev+ino pairs). list is read-only; add/del are mutating.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"op"},
				"properties": map[string]any{
					"op":        map[string]any{"type": "string", "enum": []string{"list", "add", "del"}},
					"pid":       map[string]any{"type": "integer", "minimum": 1},
					"cgroup_id": map[string]any{"type": "integer", "minimum": 1},
					"comm":      map[string]any{"type": "string"},
					"binary":    map[string]any{"type": "string", "description": "executable path resolved to a (dev, ino) inode key"},
					"dev":       map[string]any{"type": "integer", "minimum": 0},
					"ino":       map[string]any{"type": "integer", "minimum": 1},
					"pin_dir":   map[string]any{"type": "string", "description": "optional; must match the server-configured sys pin directory"},
				},
			},
		},
		{
			Name:        "sys_quarantine",
			Description: "List or modify bidirectional sys<->XDP peer quarantine entries with TTL. list is read-only; add/remove are mutating.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"op"},
				"properties": map[string]any{
					"op":      map[string]any{"type": "string", "enum": []string{"list", "add", "remove"}},
					"ip":      map[string]any{"type": "string", "description": "peer IP address for add/remove"},
					"target":  map[string]any{"type": "string", "enum": []string{"sys", "xdp", "both"}, "default": "both"},
					"ttl":     map[string]any{"type": "string", "default": "5m", "description": "quarantine TTL duration (e.g. 5m)"},
					"score":   map[string]any{"type": "integer", "minimum": 0, "default": 250},
					"pin_dir": map[string]any{"type": "string", "description": "optional; must match the server-configured sys pin directory"},
				},
			},
		},
		{
			Name:        "sys_cg_policy",
			Description: "List or modify per-cgroup multi-model sys policies (model_id 0..3, enforcement mode, policy mask, confidence threshold). list is read-only; set/remove are mutating.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"op"},
				"properties": map[string]any{
					"op":             map[string]any{"type": "string", "enum": []string{"list", "set", "remove"}},
					"cgroup":         map[string]any{"type": []string{"string", "integer"}, "description": "cgroup v2 path or numeric cgroup ID"},
					"model_id":       map[string]any{"type": "integer", "minimum": 0, "maximum": bpf.SysMaxModels - 1, "default": 0},
					"enforce":        map[string]any{"type": "string", "enum": []string{"audit", "lsm", "sigstop", "sigkill", "signal-stop", "signal-kill"}, "default": "audit"},
					"policy_mask":    map[string]any{"type": "integer", "minimum": 0, "default": 0xFE},
					"conf_threshold": map[string]any{"type": "integer", "minimum": 0, "maximum": 255, "default": 220},
					"pin_dir":        map[string]any{"type": "string", "description": "optional; must match the server-configured sys pin directory"},
				},
			},
		},
	}
}

func validateSysPinDir(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return errInvalidParams("sys pin_dir must be an absolute path")
	}
	clean := filepath.Clean(dir)
	if clean != dir {
		return errInvalidParams("sys pin_dir %q must be clean (no . or .. components or trailing slash)", dir)
	}
	if !strings.HasPrefix(clean, sysBPFPinRoot) {
		return errInvalidParams("sys pin_dir %q must reside under %s", dir, sysBPFPinRoot)
	}
	return nil
}

// resolveSysPinDir validates the optional per-call pin_dir argument and returns
// the server-configured pin directory. Clients can never point the server at an
// arbitrary filesystem path.
func (s *Server) resolveSysPinDir(arg string) (string, error) {
	if err := validateSysPinDir(s.sysPinDir); err != nil {
		return "", err
	}
	if arg == "" {
		return s.sysPinDir, nil
	}
	if err := validateSysPinDir(arg); err != nil {
		return "", err
	}
	if arg != s.sysPinDir {
		return "", errInvalidParams("pin_dir %q does not match configured sys pin directory", arg)
	}
	return s.sysPinDir, nil
}

func decodeOptionalArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, nullJSON) {
		return nil
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return errInvalidParams("invalid arguments: %v", err)
	}
	return nil
}

func decodeRequiredArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, nullJSON) {
		return errInvalidParams("arguments object required")
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return errInvalidParams("invalid arguments: %v", err)
	}
	return nil
}

func parseLatentVec(vals []int) ([wire.V2InDim]int8, error) {
	var latent [wire.V2InDim]int8
	if len(vals) != wire.V2InDim {
		return latent, errInvalidParams("latent_vec must have exactly %d elements, got %d", wire.V2InDim, len(vals))
	}
	for i, v := range vals {
		if v < -128 || v > 127 {
			return latent, errInvalidParams("latent_vec[%d]=%d out of int8 range [-128..127]", i, v)
		}
		latent[i] = int8(v)
	}
	return latent, nil
}

func (s *Server) callTool(name string, rawArgs json.RawMessage) (any, error) {
	switch name {
	case "swarm_ping":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			Nodes []string `json:"nodes"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.PingAll(a.Nodes)

	case "swarm_dispatch_latent":
		if err := s.toolPermitted(name, true); err != nil {
			return nil, err
		}
		var a struct {
			Nodes     []string `json:"nodes"`
			Action    string   `json:"action"`
			LatentVec []int    `json:"latent_vec"`
			Key       string   `json:"key"`
			Value     string   `json:"value"`
			Subop     uint8    `json:"subop"`
			ModelID   uint8    `json:"model_id"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.ModelID >= wire.V2MaxModels {
			return nil, errInvalidParams("model_id %d out of range [0..%d]", a.ModelID, wire.V2MaxModels-1)
		}
		var latent [wire.V2InDim]int8
		if len(a.LatentVec) > 0 {
			var err error
			latent, err = parseLatentVec(a.LatentVec)
			if err != nil {
				return nil, err
			}
		} else if a.Action != "" {
			act, err := nn.ParseSwarmAction(a.Action)
			if err != nil {
				return nil, errInvalidParams("%v", err)
			}
			latent = nn.EncodeLatentIntent(act, 0, 0)
		} else {
			return nil, errInvalidParams("provide either 64-element latent_vec or action")
		}
		var operand []byte
		if a.Key != "" || a.Value != "" {
			var err error
			operand, err = wire.EncodeBinaryOperand([]byte(a.Key), []byte(a.Value))
			if err != nil {
				return nil, errInvalidParams("%v", err)
			}
		}
		return s.coord.DispatchLatent(a.Nodes, a.ModelID, a.Subop, latent, operand)

	case "swarm_fs_op":
		var a struct {
			Nodes   []string `json:"nodes"`
			Op      string   `json:"op"`
			Path    string   `json:"path"`
			Content string   `json:"content"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		var act uint8
		isMutating := false
		switch a.Op {
		case "stat":
			act = nn.SwarmActFSStat
		case "write":
			act = nn.SwarmActFSWrite
			isMutating = true
		case "read":
			act = nn.SwarmActFSRead
		case "list":
			act = nn.SwarmActFSList
		default:
			return nil, errInvalidParams("unsupported fs op %q (use write, read, stat, list)", a.Op)
		}
		if err := s.toolPermitted(name, isMutating); err != nil {
			return nil, err
		}
		operand, err := wire.EncodeBinaryOperand([]byte(a.Path), []byte(a.Content))
		if err != nil {
			return nil, errInvalidParams("%v", err)
		}
		return s.coord.DispatchLatent(a.Nodes, 0, 0, nn.EncodeLatentIntent(act, 0, 0), operand)

	case "swarm_sys_metrics":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			Nodes []string `json:"nodes"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.DispatchLatent(a.Nodes, 0, 0, nn.EncodeLatentIntent(nn.SwarmActSysMetrics, 0, 0), nil)

	case "swarm_kv":
		var a struct {
			Nodes []string `json:"nodes"`
			Op    string   `json:"op"`
			Key   string   `json:"key"`
			Value string   `json:"value"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Op == "digest" {
			if err := s.toolPermitted(name, false); err != nil {
				return nil, err
			}
			return s.coord.KVDigest(a.Nodes)
		}
		var subop uint8
		isMutating := false
		switch a.Op {
		case "get":
			subop = wire.SwarmSubopKVGet
		case "put":
			subop = wire.SwarmSubopKVPut
			isMutating = true
		case "del":
			subop = wire.SwarmSubopKVDel
			isMutating = true
		default:
			return nil, errInvalidParams("unsupported kv op %q (use get, put, del, digest)", a.Op)
		}
		if err := s.toolPermitted(name, isMutating); err != nil {
			return nil, err
		}
		operand, err := wire.EncodeBinaryOperand([]byte(a.Key), []byte(a.Value))
		if err != nil {
			return nil, errInvalidParams("%v", err)
		}
		return s.coord.DispatchLatent(a.Nodes, 0, subop, nn.EncodeLatentIntent(nn.SwarmActKVState, 0, 0), operand)

	case "swarm_latent_relay":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			SourceNode   string `json:"source_node"`
			TargetNode   string `json:"target_node"`
			SourceAction string `json:"source_action"`
			Path         string `json:"path"`
			TargetModel  *uint8 `json:"target_model"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.SourceNode == "" || a.TargetNode == "" {
			return nil, errInvalidParams("source_node and target_node are required")
		}
		targetModel := uint8(1)
		if a.TargetModel != nil {
			targetModel = *a.TargetModel
		}
		if targetModel >= wire.V2MaxModels {
			return nil, errInvalidParams("target_model %d out of range [0..%d]", targetModel, wire.V2MaxModels-1)
		}
		if a.SourceAction == "" {
			a.SourceAction = "sys_metrics"
		}
		act, err := nn.ParseSwarmAction(a.SourceAction)
		if err != nil {
			return nil, errInvalidParams("%v", err)
		}
		if act == nn.SwarmActFSWrite || act == nn.SwarmActNetPolicy {
			if err := s.toolPermitted(name, true); err != nil {
				return nil, err
			}
		}
		var operand []byte
		if a.Path != "" {
			operand, err = wire.EncodeBinaryOperand([]byte(a.Path), nil)
			if err != nil {
				return nil, errInvalidParams("%v", err)
			}
		}
		return s.coord.LatentRelay(a.SourceNode, a.TargetNode, 0, targetModel, act, operand)

	case "swarm_plugin_load":
		if err := s.toolPermitted(name, true); err != nil {
			return nil, err
		}
		var a struct {
			Nodes       []string `json:"nodes"`
			Slot        uint8    `json:"slot"`
			Module      string   `json:"module"`
			Param0      uint32   `json:"param0"`
			Param1      uint32   `json:"param1"`
			Param2      uint32   `json:"param2"`
			AdaptThresh uint32   `json:"adapt_thresh"`
			AdaptStep   uint32   `json:"adapt_step"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Slot >= wire.V2MaxPlugins {
			return nil, errInvalidParams("slot %d out of range [0..%d]", a.Slot, wire.V2MaxPlugins-1)
		}
		if a.Module == "" {
			return nil, errInvalidParams("module is required")
		}
		return s.coord.LoadPluginWithAdapt(a.Nodes, a.Slot, a.Module, a.Param0, a.Param1, a.AdaptThresh, a.AdaptStep, a.Param2)

	case "swarm_plugin_unload":
		if err := s.toolPermitted(name, true); err != nil {
			return nil, err
		}
		var a struct {
			Nodes []string `json:"nodes"`
			Slot  uint8    `json:"slot"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Slot >= wire.V2MaxPlugins {
			return nil, errInvalidParams("slot %d out of range [0..%d]", a.Slot, wire.V2MaxPlugins-1)
		}
		return s.coord.UnloadPlugin(a.Nodes, a.Slot)

	case "swarm_plugin_exec":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			Nodes      []string `json:"nodes"`
			Slot       uint8    `json:"slot"`
			Payload    string   `json:"payload"`
			PayloadHex string   `json:"payload_hex"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Slot >= wire.V2MaxPlugins {
			return nil, errInvalidParams("slot %d out of range [0..%d]", a.Slot, wire.V2MaxPlugins-1)
		}
		var data []byte
		if a.PayloadHex != "" {
			var err error
			data, err = hex.DecodeString(a.PayloadHex)
			if err != nil {
				return nil, errInvalidParams("decode payload_hex: %v", err)
			}
		} else {
			data = []byte(a.Payload)
		}
		if len(data) > wire.SwarmOperandMax {
			return nil, errInvalidParams("payload length %d exceeds max %d bytes", len(data), wire.SwarmOperandMax)
		}
		return s.coord.ExecPlugin(a.Nodes, a.Slot, data)

	case "swarm_lock":
		var a struct {
			Nodes []string `json:"nodes"`
			Op    string   `json:"op"`
			Lock  string   `json:"lock"`
			TTLMS uint32   `json:"ttl_ms"`
			Token uint64   `json:"token"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Lock == "" {
			return nil, errInvalidParams("lock name is required")
		}
		isMutating := a.Op != "status"
		switch a.Op {
		case "acquire", "release", "status":
		default:
			return nil, errInvalidParams("unsupported lock op %q (use acquire, release, status)", a.Op)
		}
		if err := s.toolPermitted(name, isMutating); err != nil {
			return nil, err
		}
		if a.Op == "release" && a.Token == 0 {
			return nil, errInvalidParams("lock release requires a non-zero fencing token")
		}
		return s.coord.LockOp(a.Nodes, a.Op, a.Lock, a.TTLMS, a.Token)

	case "swarm_plugin_telemetry":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			Nodes []string `json:"nodes"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.PluginTelemetry(a.Nodes)

	case "swarm_adapt":
		if err := s.toolPermitted(name, true); err != nil {
			return nil, err
		}
		var a struct {
			Nodes       []string `json:"nodes"`
			Mode        string   `json:"mode"`
			Slot        uint8    `json:"slot"`
			AdaptThresh uint32   `json:"adapt_thresh"`
			AdaptStep   uint32   `json:"adapt_step"`
			TargetClass uint8    `json:"target_class"`
			BiasDelta   int32    `json:"bias_delta"`
			ConfStep    uint8    `json:"conf_step"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Slot >= wire.V2MaxPlugins {
			return nil, errInvalidParams("slot %d out of range [0..%d]", a.Slot, wire.V2MaxPlugins-1)
		}
		if a.TargetClass >= wire.V2OutDim {
			return nil, errInvalidParams("target_class %d out of range [0..%d]", a.TargetClass, wire.V2OutDim-1)
		}
		return s.coord.AdaptControl(a.Nodes, a.Mode, a.Slot, a.AdaptThresh, a.AdaptStep, a.TargetClass, a.BiasDelta, a.ConfStep)

	case "swarm_kernel_forward":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			SourceNode  string `json:"source_node"`
			TargetNode  string `json:"target_node"`
			PeerSlot    uint8  `json:"peer_slot"`
			SourceModel uint8  `json:"source_model"`
			TargetModel *uint8 `json:"target_model"`
			Action      string `json:"action"`
			LatentVec   []int  `json:"latent_vec"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.SourceNode == "" || a.TargetNode == "" {
			return nil, errInvalidParams("source_node and target_node are required")
		}
		if a.PeerSlot >= wire.V2MaxPeers {
			return nil, errInvalidParams("peer_slot %d out of range [0..%d]", a.PeerSlot, wire.V2MaxPeers-1)
		}
		targetModel := uint8(1)
		if a.TargetModel != nil {
			targetModel = *a.TargetModel
		}
		if a.SourceModel >= wire.V2MaxModels || targetModel >= wire.V2MaxModels {
			return nil, errInvalidParams("model_id out of range [0..%d]", wire.V2MaxModels-1)
		}
		var latent [wire.V2InDim]int8
		if len(a.LatentVec) > 0 {
			var err error
			latent, err = parseLatentVec(a.LatentVec)
			if err != nil {
				return nil, err
			}
		} else {
			if a.Action == "" {
				a.Action = "sys_metrics"
			}
			act, err := nn.ParseSwarmAction(a.Action)
			if err != nil {
				return nil, errInvalidParams("%v", err)
			}
			latent = nn.EncodeLatentIntent(act, 0, 0)
		}
		return s.coord.KernelForward(a.SourceNode, a.TargetNode, a.PeerSlot, a.SourceModel, targetModel, latent)

	case "swarm_blob_sync":
		if err := s.toolPermitted(name, true); err != nil {
			return nil, err
		}
		var a struct {
			SourceNode string `json:"source_node"`
			Kind       string `json:"kind"`
			ModelID    uint8  `json:"model_id"`
			Path       string `json:"path"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.SourceNode == "" {
			return nil, errInvalidParams("source_node is required")
		}
		if a.ModelID >= wire.V2MaxModels {
			return nil, errInvalidParams("model_id %d out of range [0..%d]", a.ModelID, wire.V2MaxModels-1)
		}
		if a.Kind != "model" && a.Kind != "file" && a.Kind != "sys_model" {
			return nil, errInvalidParams("unsupported kind %q (use model, file, or sys_model)", a.Kind)
		}
		if a.Kind == "sys_model" {
			if a.ModelID >= bpf.SysMaxModels {
				return nil, errInvalidParams("model_id %d out of range [0..%d] for sys_model", a.ModelID, bpf.SysMaxModels-1)
			}
			key := "sys_model"
			if a.Path != "" {
				key = "sys_model:" + a.Path
			}
			operand, err := wire.EncodeBinaryOperand([]byte(key), []byte{a.ModelID & (bpf.SysMaxModels - 1)})
			if err != nil {
				return nil, err
			}
			return s.coord.DispatchLatent([]string{a.SourceNode}, 0, wire.SwarmSubopBlobSync, nn.EncodeLatentIntent(nn.SwarmActNetPolicy, 0, 0), operand)
		}
		return s.coord.BlobSync(a.SourceNode, a.Kind, a.Path, a.ModelID)

	case "sys_stats":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			PinDir string `json:"pin_dir"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		pinDir, err := s.resolveSysPinDir(a.PinDir)
		if err != nil {
			return nil, err
		}
		if s.sys.readStats == nil {
			return nil, fmt.Errorf("sys stats reader not configured")
		}
		stats, err := s.sys.readStats(pinDir)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"pin_dir": pinDir,
			"stats":   stats,
		}, nil

	case "sys_procs":
		if err := s.toolPermitted(name, false); err != nil {
			return nil, err
		}
		var a struct {
			Limit  int    `json:"limit"`
			PinDir string `json:"pin_dir"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		limit := a.Limit
		if limit == 0 {
			limit = 50
		}
		if limit < 1 || limit > 256 {
			return nil, errInvalidParams("limit %d out of range [1..256]", a.Limit)
		}
		pinDir, err := s.resolveSysPinDir(a.PinDir)
		if err != nil {
			return nil, err
		}
		if s.sys.readProcs == nil {
			return nil, fmt.Errorf("sys procs reader not configured")
		}
		procs, err := s.sys.readProcs(pinDir)
		if err != nil {
			return nil, err
		}
		total := len(procs)
		if len(procs) > limit {
			procs = procs[:limit]
		}
		if procs == nil {
			procs = []bpf.SysProcEntry{}
		}
		return map[string]any{
			"pin_dir": pinDir,
			"total":   total,
			"limit":   limit,
			"procs":   procs,
		}, nil

	case "sys_policy_set":
		if err := s.toolPermitted(name, true); err != nil {
			return nil, err
		}
		var a struct {
			ModelID       uint8   `json:"model_id"`
			EnforceMode   string  `json:"enforce_mode"`
			PolicyMask    *uint32 `json:"policy_mask"`
			ConfThreshold *int    `json:"conf_threshold"`
			EvalStride    *int    `json:"eval_stride"`
			PinDir        string  `json:"pin_dir"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.ModelID >= wire.V2MaxModels {
			return nil, errInvalidParams("model_id %d out of range [0..%d]", a.ModelID, wire.V2MaxModels-1)
		}
		if a.EnforceMode == "" && a.PolicyMask == nil && a.ConfThreshold == nil && a.EvalStride == nil {
			return nil, errInvalidParams("at least one of enforce_mode, policy_mask, conf_threshold, eval_stride is required")
		}
		var mode uint8
		if a.EnforceMode != "" {
			var err error
			mode, err = parseSysEnforceModeArg(a.EnforceMode)
			if err != nil {
				return nil, errInvalidParams("%v", err)
			}
		}
		if a.ConfThreshold != nil && (*a.ConfThreshold < 0 || *a.ConfThreshold > 255) {
			return nil, errInvalidParams("conf_threshold %d out of range [0..255]", *a.ConfThreshold)
		}
		if a.EvalStride != nil && (*a.EvalStride < 1 || *a.EvalStride > 255) {
			return nil, errInvalidParams("eval_stride %d out of range [1..255]", *a.EvalStride)
		}
		pinDir, err := s.resolveSysPinDir(a.PinDir)
		if err != nil {
			return nil, err
		}
		if s.sys.readCtrl == nil || s.sys.setCtrl == nil {
			return nil, fmt.Errorf("sys policy accessor not configured")
		}
		ctrl, err := s.sys.readCtrl(pinDir, a.ModelID)
		if err != nil {
			return nil, err
		}
		if a.EnforceMode != "" {
			ctrl.EnforceMode = mode
		}
		if a.PolicyMask != nil {
			ctrl.PolicyMask = *a.PolicyMask
		}
		if a.ConfThreshold != nil {
			ctrl.ConfThreshold = uint8(*a.ConfThreshold)
		}
		if a.EvalStride != nil {
			ctrl.EvalStride = uint8(*a.EvalStride)
		}
		if err := s.sys.setCtrl(pinDir, a.ModelID, ctrl); err != nil {
			return nil, err
		}
		return map[string]any{
			"pin_dir":  pinDir,
			"model_id": a.ModelID,
			"ctrl":     ctrl,
		}, nil

	case "sys_allowlist":
		var a struct {
			Op       string  `json:"op"`
			PID      *uint32 `json:"pid"`
			CgroupID *uint64 `json:"cgroup_id"`
			Comm     string  `json:"comm"`
			Binary   string  `json:"binary"`
			Dev      *uint64 `json:"dev"`
			Ino      *uint64 `json:"ino"`
			PinDir   string  `json:"pin_dir"`
		}
		if err := decodeRequiredArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		isMutating := false
		switch a.Op {
		case "list":
		case "add", "del":
			isMutating = true
		default:
			return nil, errInvalidParams("unsupported allowlist op %q (use list, add, del)", a.Op)
		}
		if err := s.toolPermitted(name, isMutating); err != nil {
			return nil, err
		}
		pinDir, err := s.resolveSysPinDir(a.PinDir)
		if err != nil {
			return nil, err
		}
		if a.Op == "list" {
			if s.sys.listAllowlist == nil {
				return nil, fmt.Errorf("sys allowlist reader not configured")
			}
			snap, err := s.sys.listAllowlist(pinDir)
			if err != nil {
				return nil, err
			}
			if snap.PIDs == nil {
				snap.PIDs = []uint32{}
			}
			if snap.Cgroups == nil {
				snap.Cgroups = []uint64{}
			}
			if snap.Comms == nil {
				snap.Comms = []string{}
			}
			if snap.Inodes == nil {
				snap.Inodes = []bpf.SysInodeKey{}
			}
			return map[string]any{
				"pin_dir":   pinDir,
				"allowlist": snap,
			}, nil
		}
		// add / del: exactly one target selector must be provided.
		hasDevIno := a.Dev != nil || a.Ino != nil
		provided := 0
		if a.PID != nil {
			provided++
		}
		if a.CgroupID != nil {
			provided++
		}
		if a.Comm != "" {
			provided++
		}
		if a.Binary != "" {
			provided++
		}
		if hasDevIno {
			provided++
		}
		if provided != 1 {
			return nil, errInvalidParams("provide exactly one of pid, cgroup_id, comm, binary, or dev+ino for allowlist %s", a.Op)
		}
		if hasDevIno && (a.Dev == nil || a.Ino == nil) {
			return nil, errInvalidParams("both dev and ino must be provided")
		}
		var target map[string]any
		switch {
		case a.PID != nil:
			if *a.PID == 0 {
				return nil, errInvalidParams("pid must be non-zero")
			}
			var fn func(string, uint32) error
			if a.Op == "add" {
				fn = s.sys.addAllowPID
			} else {
				fn = s.sys.delAllowPID
			}
			if fn == nil {
				return nil, fmt.Errorf("sys allowlist writer not configured")
			}
			if err := fn(pinDir, *a.PID); err != nil {
				return nil, err
			}
			target = map[string]any{"pid": *a.PID}
		case a.CgroupID != nil:
			if *a.CgroupID == 0 {
				return nil, errInvalidParams("cgroup_id must be non-zero")
			}
			var fn func(string, uint64) error
			if a.Op == "add" {
				fn = s.sys.addAllowCgroup
			} else {
				fn = s.sys.delAllowCgroup
			}
			if fn == nil {
				return nil, fmt.Errorf("sys allowlist writer not configured")
			}
			if err := fn(pinDir, *a.CgroupID); err != nil {
				return nil, err
			}
			target = map[string]any{"cgroup_id": *a.CgroupID}
		case a.Binary != "":
			if s.sys.resolveBinaryInode == nil {
				return nil, fmt.Errorf("sys binary resolver not configured")
			}
			key, err := s.sys.resolveBinaryInode(a.Binary)
			if err != nil {
				return nil, err
			}
			var fn func(string, bpf.SysInodeKey) error
			if a.Op == "add" {
				fn = s.sys.addAllowInode
			} else {
				fn = s.sys.delAllowInode
			}
			if fn == nil {
				return nil, fmt.Errorf("sys allowlist writer not configured")
			}
			if err := fn(pinDir, key); err != nil {
				return nil, err
			}
			target = map[string]any{"binary": a.Binary, "dev": key.Dev, "ino": key.Ino}
		case hasDevIno:
			key := bpf.SysInodeKey{Dev: *a.Dev, Ino: *a.Ino}
			if key.Ino == 0 {
				return nil, errInvalidParams("ino must be non-zero")
			}
			var fn func(string, bpf.SysInodeKey) error
			if a.Op == "add" {
				fn = s.sys.addAllowInode
			} else {
				fn = s.sys.delAllowInode
			}
			if fn == nil {
				return nil, fmt.Errorf("sys allowlist writer not configured")
			}
			if err := fn(pinDir, key); err != nil {
				return nil, err
			}
			target = map[string]any{"dev": key.Dev, "ino": key.Ino}
		default:
			var fn func(string, string) error
			if a.Op == "add" {
				fn = s.sys.addAllowComm
			} else {
				fn = s.sys.delAllowComm
			}
			if fn == nil {
				return nil, fmt.Errorf("sys allowlist writer not configured")
			}
			if err := fn(pinDir, a.Comm); err != nil {
				return nil, err
			}
			target = map[string]any{"comm": a.Comm}
		}
		return map[string]any{
			"pin_dir": pinDir,
			"op":      a.Op,
			"updated": target,
		}, nil

	case "sys_cg_policy":
		var a struct {
			Op            string          `json:"op"`
			Cgroup        json.RawMessage `json:"cgroup"`
			ModelID       *int            `json:"model_id"`
			Enforce       string          `json:"enforce"`
			PolicyMask    *uint32         `json:"policy_mask"`
			ConfThreshold *int            `json:"conf_threshold"`
			PinDir        string          `json:"pin_dir"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		isMutating := false
		switch a.Op {
		case "list":
		case "set", "remove":
			isMutating = true
		default:
			return nil, errInvalidParams("unsupported sys_cg_policy op %q (use list, set, remove)", a.Op)
		}
		if err := s.toolPermitted(name, isMutating); err != nil {
			return nil, err
		}
		pinDir, err := s.resolveSysPinDir(a.PinDir)
		if err != nil {
			return nil, err
		}
		if a.Op == "list" {
			if s.sys.listCgroupPolicies == nil {
				return nil, fmt.Errorf("sys cgroup policy reader not configured")
			}
			entries, err := s.sys.listCgroupPolicies(pinDir)
			if err != nil {
				return nil, err
			}
			if entries == nil {
				entries = []bpf.SysCgroupPolicyEntry{}
			}
			return map[string]any{
				"pin_dir":  pinDir,
				"policies": entries,
			}, nil
		}
		cgSpec := ""
		if trimmed := bytes.TrimSpace(a.Cgroup); len(trimmed) > 0 && !bytes.Equal(trimmed, nullJSON) {
			if trimmed[0] == '"' {
				if err := json.Unmarshal(trimmed, &cgSpec); err != nil {
					return nil, errInvalidParams("invalid cgroup: %v", err)
				}
			} else {
				var id uint64
				if err := json.Unmarshal(trimmed, &id); err != nil {
					return nil, errInvalidParams("invalid cgroup (want id or path): %v", err)
				}
				cgSpec = strconv.FormatUint(id, 10)
			}
		}
		cgSpec = strings.TrimSpace(cgSpec)
		if cgSpec == "" {
			return nil, errInvalidParams("cgroup is required for sys_cg_policy %s", a.Op)
		}
		if s.sys.resolveCgroupID == nil {
			return nil, fmt.Errorf("sys cgroup resolver not configured")
		}
		cgID, err := s.sys.resolveCgroupID(cgSpec)
		if err != nil {
			return nil, errInvalidParams("%v", err)
		}
		if cgID == 0 {
			return nil, errInvalidParams("cgroup must resolve to a non-zero id")
		}
		if a.Op == "remove" {
			if s.sys.removeCgroupPolicy == nil {
				return nil, fmt.Errorf("sys cgroup policy writer not configured")
			}
			if err := s.sys.removeCgroupPolicy(pinDir, cgID); err != nil {
				return nil, err
			}
			return map[string]any{
				"pin_dir":   pinDir,
				"cgroup_id": cgID,
				"removed":   true,
			}, nil
		}
		modelID := 0
		if a.ModelID != nil {
			modelID = *a.ModelID
		}
		if modelID < 0 || modelID >= bpf.SysMaxModels {
			return nil, errInvalidParams("model_id %d out of range [0..%d]", modelID, bpf.SysMaxModels-1)
		}
		mode := uint8(bpf.SysEnforceAudit)
		if a.Enforce != "" {
			mode, err = parseSysEnforceModeArg(a.Enforce)
			if err != nil {
				return nil, errInvalidParams("%v", err)
			}
		}
		mask := uint32(0xFE)
		if a.PolicyMask != nil {
			mask = *a.PolicyMask
		}
		confThreshold := 220
		if a.ConfThreshold != nil {
			confThreshold = *a.ConfThreshold
		}
		if confThreshold < 0 || confThreshold > 255 {
			return nil, errInvalidParams("conf_threshold %d out of range [0..255]", confThreshold)
		}
		pol := bpf.SysCgroupPolicy{
			PolicyMask:    mask,
			EnforceMode:   mode,
			ModelID:       uint8(modelID),
			ConfThreshold: uint8(confThreshold),
		}
		if s.sys.setCgroupPolicy == nil {
			return nil, fmt.Errorf("sys cgroup policy writer not configured")
		}
		if err := s.sys.setCgroupPolicy(pinDir, cgID, pol); err != nil {
			return nil, err
		}
		return map[string]any{
			"pin_dir":   pinDir,
			"cgroup_id": cgID,
			"policy":    pol,
		}, nil

	case "sys_quarantine":
		var a struct {
			Op     string  `json:"op"`
			IP     string  `json:"ip"`
			Target string  `json:"target"`
			TTL    string  `json:"ttl"`
			Score  *uint32 `json:"score"`
			PinDir string  `json:"pin_dir"`
		}
		if err := decodeOptionalArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Op == "" {
			return nil, errInvalidParams("op is required (list, add, remove)")
		}
		isMutating := false
		switch a.Op {
		case "list":
		case "add", "remove":
			isMutating = true
		default:
			return nil, errInvalidParams("unsupported quarantine op %q (use list, add, remove)", a.Op)
		}
		if err := s.toolPermitted(name, isMutating); err != nil {
			return nil, err
		}
		pinDir, err := s.resolveSysPinDir(a.PinDir)
		if err != nil {
			return nil, err
		}
		target := a.Target
		if target == "" {
			target = "both"
		}
		switch target {
		case "sys", "xdp", "both":
		default:
			return nil, errInvalidParams("unsupported quarantine target %q (use sys, xdp, both)", a.Target)
		}
		wantSys := target == "sys" || target == "both"
		wantXDP := target == "xdp" || target == "both"
		if a.Op == "list" {
			resp := map[string]any{
				"pin_dir": pinDir,
				"target":  target,
			}
			if wantSys {
				if s.sys.listSuspectPeers == nil {
					return nil, fmt.Errorf("sys quarantine reader not configured")
				}
				peers, err := s.sys.listSuspectPeers(pinDir)
				if err != nil {
					return nil, err
				}
				if peers == nil {
					peers = []bpf.SysSuspectPeerEntry{}
				}
				resp["sys_peers"] = peers
			}
			if wantXDP {
				if s.sys.listXDPQuarantine == nil {
					return nil, fmt.Errorf("xdp quarantine reader not configured")
				}
				peers, err := s.sys.listXDPQuarantine(defaultSysXDPPinDir)
				if err != nil {
					return nil, err
				}
				if peers == nil {
					peers = []bpf.XDPQuarantineEntry{}
				}
				resp["xdp_peers"] = peers
			}
			return resp, nil
		}
		if a.IP == "" {
			return nil, errInvalidParams("ip is required for quarantine %s", a.Op)
		}
		addr, err := netip.ParseAddr(a.IP)
		if err != nil {
			return nil, errInvalidParams("invalid ip %q: %v", a.IP, err)
		}
		addr = addr.Unmap()
		ttl := 5 * time.Minute
		if a.TTL != "" {
			ttl, err = time.ParseDuration(a.TTL)
			if err != nil {
				return nil, errInvalidParams("invalid ttl %q: %v", a.TTL, err)
			}
		}
		if ttl <= 0 {
			return nil, errInvalidParams("ttl must be > 0")
		}
		score := uint32(250)
		if a.Score != nil {
			score = *a.Score
		}
		if a.Op == "add" {
			if wantSys {
				if s.sys.addSuspectPeer == nil {
					return nil, fmt.Errorf("sys quarantine writer not configured")
				}
				if err := s.sys.addSuspectPeer(pinDir, addr, score, ttl); err != nil {
					return nil, err
				}
			}
			if wantXDP {
				if s.sys.quarantineXDPPeer == nil {
					return nil, fmt.Errorf("xdp quarantine writer not configured")
				}
				conf := uint8(255)
				if score < 255 {
					conf = uint8(score)
				}
				if err := s.sys.quarantineXDPPeer(defaultSysXDPPinDir, net.IP(addr.AsSlice()), 0, conf); err != nil {
					return nil, err
				}
			}
			return map[string]any{
				"pin_dir": pinDir,
				"op":      a.Op,
				"ip":      addr.String(),
				"target":  target,
				"ttl":     ttl.String(),
				"score":   score,
			}, nil
		}
		if wantSys {
			if s.sys.removeSuspectPeer == nil {
				return nil, fmt.Errorf("sys quarantine writer not configured")
			}
			if err := s.sys.removeSuspectPeer(pinDir, addr); err != nil {
				return nil, err
			}
		}
		if wantXDP {
			if s.sys.unquarantineXDPPeer == nil {
				return nil, fmt.Errorf("xdp quarantine writer not configured")
			}
			if err := s.sys.unquarantineXDPPeer(defaultSysXDPPinDir, addr); err != nil {
				return nil, err
			}
		}
		return map[string]any{
			"pin_dir": pinDir,
			"op":      a.Op,
			"ip":      addr.String(),
			"target":  target,
		}, nil

	default:
		return nil, errInvalidParams("unknown tool %q", name)
	}
}

func parseSysEnforceModeArg(s string) (uint8, error) {
	switch s {
	case "signal-stop":
		s = "sigstop"
	case "signal-kill":
		s = "sigkill"
	}
	return bpf.ParseSysEnforceMode(s)
}
