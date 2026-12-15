package mcp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/swarm"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func newTestCoord(t *testing.T) *swarm.Coordinator {
	t.Helper()
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := swarm.NewCoordinator([]swarm.NodeEndpoint{{Name: "n1", Addr: "127.0.0.1:9998"}}, k0, k1, 50*time.Millisecond, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = coord.Close() })
	return coord
}

func runRPC(t *testing.T, srv *Server, input string) []rpcResponse {
	t.Helper()
	var out bytes.Buffer
	if err := srv.ServeStdio(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	var resps []rpcResponse
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r rpcResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("unmarshal response %q: %v", line, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func TestMCPJSONRPC2ComplianceAndNegotiation(t *testing.T) {
	coord := newTestCoord(t)
	var audit bytes.Buffer
	srv := NewServerWithOptions(coord, ServerOptions{
		Version:  "v0.1.0-test",
		AuditLog: &audit,
	})

	lines := strings.Join([]string{
		`{not-valid-json`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"no_such_method"}`,
	}, "\n") + "\n"

	resps := runRPC(t, srv, lines)
	// 7 responses (notifications/initialized produces no response).
	if len(resps) != 7 {
		t.Fatalf("expected 7 JSON-RPC responses, got %d: %+v", len(resps), resps)
	}
	// Concurrent dispatch may deliver id=4 and id=5 in either order; index by ID.
	byID := make(map[string]rpcResponse, len(resps))
	var parseErrResp *rpcResponse
	for i := range resps {
		if resps[i].Error != nil && resps[i].Error.Code == -32700 {
			parseErrResp = &resps[i]
		} else {
			byID[string(resps[i].ID)] = resps[i]
		}
	}
	if parseErrResp == nil || string(parseErrResp.ID) != "null" {
		t.Fatalf("expected -32700 with id=null, got %+v", resps)
	}
	if r := byID["1"]; r.Error == nil || r.Error.Code != -32600 {
		t.Fatalf("expected -32600 on bad jsonrpc version, got %+v", r)
	}
	if r := byID["null"]; r.Error == nil || r.Error.Code != -32600 {
		t.Fatalf("expected -32600 on explicit null id, got %+v", r)
	}
	if r := byID["2"]; r.Error != nil {
		t.Fatalf("initialize error: %+v", r.Error)
	} else {
		initBytes, _ := json.Marshal(r.Result)
		if !strings.Contains(string(initBytes), `"2025-03-26"`) || !strings.Contains(string(initBytes), `"v0.1.0-test"`) {
			t.Fatalf("unexpected initialize result: %s", initBytes)
		}
	}
	if r := byID["3"]; r.Error != nil {
		t.Fatalf("tools/list error: %+v", r.Error)
	} else {
		listBytes, _ := json.Marshal(r.Result)
		if !strings.Contains(string(listBytes), `"swarm_ping"`) || strings.Contains(string(listBytes), `"swarm_blob_sync"`) {
			t.Fatalf("read-only tools/list unexpected: %s", listBytes)
		}
	}
	// With AllowMutations=true, all 18 tools (including swarm_blob_sync and sys_policy_set) are advertised.
	srvMut := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &audit})
	mutResps := runRPC(t, srvMut, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n")
	mutBytes, _ := json.Marshal(mutResps[0].Result)
	if !strings.Contains(string(mutBytes), `"swarm_blob_sync"`) || !strings.Contains(string(mutBytes), `"swarm_plugin_load"`) {
		t.Fatalf("AllowMutations tools/list missing mutating tools: %s", mutBytes)
	}
	if r := byID["4"]; r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for unknown tool, got %+v", r)
	}
	if r := byID["5"]; r.Error == nil || r.Error.Code != -32601 {
		t.Fatalf("expected -32601 for unknown method, got %+v", r)
	}
}

func TestMCPReadOnlyPolicyDefaultAndAuditLog(t *testing.T) {
	coord := newTestCoord(t)
	var audit bytes.Buffer
	// Default ServerOptions has AllowMutations=false (read-only).
	srv := NewServerWithOptions(coord, ServerOptions{AuditLog: &audit})

	mutatingCalls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"swarm_fs_op","arguments":{"op":"write","path":"a.txt","content":"hi"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"swarm_kv","arguments":{"op":"put","key":"k","value":"v"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"swarm_lock","arguments":{"op":"acquire","lock":"l"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"swarm_plugin_load","arguments":{"slot":0,"module":"mod_entropy_probe"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"swarm_adapt","arguments":{"mode":"apply"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"swarm_blob_sync","arguments":{"source_node":"n1","kind":"file","path":"a"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"swarm_dispatch_latent","arguments":{"action":"fs_write"}}}`,
	}

	resps := runRPC(t, srv, strings.Join(mutatingCalls, "\n")+"\n")
	if len(resps) != len(mutatingCalls) {
		t.Fatalf("expected %d responses, got %d", len(mutatingCalls), len(resps))
	}
	for i, r := range resps {
		raw, _ := json.Marshal(r)
		if !strings.Contains(string(raw), "allow-mutations") && (r.Error == nil) {
			t.Fatalf("mutating call %d was not blocked in read-only mode: %s", i, raw)
		}
	}
	// Audit log must record every blocked tool call.
	if strings.Count(audit.String(), `"tool"`) < len(mutatingCalls) {
		t.Fatalf("expected audit log entries for all calls, got:\n%s", audit.String())
	}
}

func TestMCPRequireInitAndMaxLineCap(t *testing.T) {
	coord := newTestCoord(t)
	var audit bytes.Buffer
	srv := NewServerWithOptions(coord, ServerOptions{
		RequireInit:  true,
		MaxLineBytes: 256,
		AuditLog:     &audit,
	})

	// Before initialize -> tools/list rejected.
	resps := runRPC(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n")
	if len(resps) != 1 || resps[0].Error == nil {
		t.Fatalf("expected error before initialize, got %+v", resps)
	}

	// Oversized line (>256 bytes) -> -32600 error, server stays alive for subsequent request.
	oversized := `{"jsonrpc":"2.0","id":2,"method":"ping","pad":"` + strings.Repeat("A", 300) + `"}` + "\n"
	followUp := `{"jsonrpc":"2.0","id":3,"method":"ping"}` + "\n"
	resps2 := runRPC(t, srv, oversized+followUp)
	if len(resps2) != 2 || resps2[0].Error == nil || resps2[0].Error.Code != -32600 || resps2[1].Error != nil {
		t.Fatalf("expected -32600 then ok ping, got %+v", resps2)
	}
}

func callToolRPC(t *testing.T, srv *Server, id int, name string, args map[string]any) rpcResponse {
	t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resps := runRPC(t, srv, string(raw)+"\n")
	if len(resps) != 1 {
		t.Fatalf("expected 1 response, got %d", len(resps))
	}
	return resps[0]
}

func toolResultText(t *testing.T, r rpcResponse) string {
	t.Helper()
	if r.Error != nil {
		t.Fatalf("unexpected rpc error: %+v", r.Error)
	}
	m, ok := r.Result.(map[string]any)
	if !ok {
		t.Fatalf("unexpected result type %T", r.Result)
	}
	if isErr, _ := m["isError"].(bool); isErr {
		t.Fatalf("tool returned isError: %v", m)
	}
	content, ok := m["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("unexpected content: %v", m)
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	return text
}

func toolIsError(t *testing.T, r rpcResponse) string {
	t.Helper()
	if r.Error != nil {
		return r.Error.Message
	}
	m, ok := r.Result.(map[string]any)
	if !ok {
		return ""
	}
	if isErr, _ := m["isError"].(bool); !isErr {
		return ""
	}
	content, _ := m["content"].([]any)
	if len(content) == 0 {
		return ""
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	return text
}

func TestMCPToolCatalogIncludesSysTools(t *testing.T) {
	coord := newTestCoord(t)
	var audit bytes.Buffer
	srv := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &audit})
	resps := runRPC(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n")
	if len(resps) != 1 || resps[0].Error != nil {
		t.Fatalf("tools/list failed: %+v", resps)
	}
	raw, _ := json.Marshal(resps[0].Result)
	var parsed struct {
		Tools []toolSpec `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Tools) != 20 {
		t.Fatalf("expected 20 tools with AllowMutations, got %d", len(parsed.Tools))
	}
	names := make(map[string]bool, len(parsed.Tools))
	for _, tool := range parsed.Tools {
		names[tool.Name] = true
	}
	for _, want := range []string{"sys_stats", "sys_procs", "sys_policy_set", "sys_allowlist", "sys_quarantine", "sys_cg_policy"} {
		if !names[want] {
			t.Fatalf("missing tool %q in catalog", want)
		}
	}

	// Default read-only server hides always-mutating sys_policy_set.
	ro := NewServerWithOptions(coord, ServerOptions{AuditLog: &audit})
	roResps := runRPC(t, ro, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n")
	roRaw, _ := json.Marshal(roResps[0].Result)
	if strings.Contains(string(roRaw), `"sys_policy_set"`) {
		t.Fatalf("read-only tools/list must not advertise sys_policy_set: %s", roRaw)
	}
	if !strings.Contains(string(roRaw), `"sys_stats"`) || !strings.Contains(string(roRaw), `"sys_procs"`) || !strings.Contains(string(roRaw), `"sys_allowlist"`) || !strings.Contains(string(roRaw), `"sys_quarantine"`) || !strings.Contains(string(roRaw), `"sys_cg_policy"`) {
		t.Fatalf("read-only tools/list missing sys read tools: %s", roRaw)
	}
}

func TestMCPSysStatsAndProcs(t *testing.T) {
	coord := newTestCoord(t)
	var audit bytes.Buffer
	srv := NewServerWithOptions(coord, ServerOptions{AuditLog: &audit})
	statsDir := ""
	srv.sys.readStats = func(pinDir string) (bpf.SysStats, error) {
		statsDir = pinDir
		return bpf.SysStats{EventsTotal: 42, EvalCount: 7, EnforceMode: "audit", LSMAttached: false}, nil
	}
	srv.sys.readProcs = func(pinDir string) ([]bpf.SysProcEntry, error) {
		return []bpf.SysProcEntry{
			{TGID: 1, Comm: "init"},
			{TGID: 2, Comm: "bash"},
			{TGID: 3, Comm: "python"},
			{TGID: 4, Comm: "curl"},
		}, nil
	}

	r := callToolRPC(t, srv, 1, "sys_stats", map[string]any{})
	text := toolResultText(t, r)
	if statsDir != defaultSysPinDir {
		t.Fatalf("expected default pin dir %q, got %q", defaultSysPinDir, statsDir)
	}
	if !strings.Contains(text, `"events_total":42`) || !strings.Contains(text, `"enforce_mode":"audit"`) {
		t.Fatalf("unexpected sys_stats result: %s", text)
	}

	// Default limit 50 returns all 4 procs.
	r = callToolRPC(t, srv, 2, "sys_procs", map[string]any{})
	text = toolResultText(t, r)
	var procsResp struct {
		Total int                `json:"total"`
		Limit int                `json:"limit"`
		Procs []bpf.SysProcEntry `json:"procs"`
	}
	if err := json.Unmarshal([]byte(text), &procsResp); err != nil {
		t.Fatalf("decode sys_procs: %v (%s)", err, text)
	}
	if procsResp.Total != 4 || procsResp.Limit != 50 || len(procsResp.Procs) != 4 {
		t.Fatalf("unexpected default sys_procs: %+v", procsResp)
	}

	// Explicit limit truncates while reporting total.
	r = callToolRPC(t, srv, 3, "sys_procs", map[string]any{"limit": 2})
	text = toolResultText(t, r)
	if err := json.Unmarshal([]byte(text), &procsResp); err != nil {
		t.Fatalf("decode limited sys_procs: %v", err)
	}
	if procsResp.Total != 4 || procsResp.Limit != 2 || len(procsResp.Procs) != 2 || procsResp.Procs[0].TGID != 1 {
		t.Fatalf("unexpected limited sys_procs: %+v", procsResp)
	}

	// Limit bounds enforcement.
	r = callToolRPC(t, srv, 4, "sys_procs", map[string]any{"limit": 257})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for limit 257, got %+v", r)
	}

	// pin_dir validation: arbitrary or different paths are rejected.
	r = callToolRPC(t, srv, 5, "sys_stats", map[string]any{"pin_dir": "/etc"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for pin_dir outside /sys/fs/bpf, got %+v", r)
	}
	r = callToolRPC(t, srv, 6, "sys_stats", map[string]any{"pin_dir": "/sys/fs/bpf/other"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for pin_dir not matching config, got %+v", r)
	}
	r = callToolRPC(t, srv, 7, "sys_stats", map[string]any{"pin_dir": "/sys/fs/bpf/syn4ps3_sys"})
	if text := toolResultText(t, r); !strings.Contains(text, `"events_total":42`) {
		t.Fatalf("expected matching pin_dir to succeed: %s", text)
	}

	// Custom configured pin dir is used and must be under /sys/fs/bpf.
	custom := NewServerWithOptions(coord, ServerOptions{
		AuditLog:  &audit,
		SysPinDir: "/sys/fs/bpf/custom_sys",
	})
	custom.sys.readStats = func(pinDir string) (bpf.SysStats, error) {
		statsDir = pinDir
		return bpf.SysStats{EventsTotal: 99}, nil
	}
	r = callToolRPC(t, custom, 8, "sys_stats", map[string]any{})
	toolResultText(t, r)
	if statsDir != "/sys/fs/bpf/custom_sys" {
		t.Fatalf("custom pin dir not used: %q", statsDir)
	}
	r = callToolRPC(t, custom, 9, "sys_stats", map[string]any{"pin_dir": "/sys/fs/bpf/custom_sys/../evil"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for traversal pin_dir, got %+v", r)
	}

	bad := NewServerWithOptions(coord, ServerOptions{AuditLog: &audit, SysPinDir: "/tmp/evil"})
	r = callToolRPC(t, bad, 10, "sys_stats", map[string]any{})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for configured pin dir outside /sys/fs/bpf, got %+v", r)
	}
}

func TestMCPSysPolicySetPolicyEnforcement(t *testing.T) {
	coord := newTestCoord(t)
	var audit bytes.Buffer
	ro := NewServerWithOptions(coord, ServerOptions{AuditLog: &audit})

	// Default read-only mode blocks struct updates.
	r := callToolRPC(t, ro, 1, "sys_policy_set", map[string]any{"enforce_mode": "lsm"})
	msg := toolIsError(t, r)
	if !strings.Contains(msg, "allow-mutations") {
		t.Fatalf("expected read-only denial mentioning allow-mutations, got %q (%+v)", msg, r)
	}

	// Allowed mutation updates only the requested fields and preserves the rest.
	var auditMut bytes.Buffer
	srv := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &auditMut})
	stored := bpf.SysCtrl{
		ActiveSlot:    3,
		PolicyMask:    1,
		ActiveModelID: 2,
		EnforceMode:   bpf.SysEnforceAudit,
		EvalStride:    1,
		ConfThreshold: 100,
	}
	var gotModel uint8
	var gotPin string
	srv.sys.readCtrl = func(pinDir string, modelID uint8) (bpf.SysCtrl, error) {
		if modelID != 1 {
			t.Fatalf("unexpected model_id %d", modelID)
		}
		gotModel = modelID
		gotPin = pinDir
		return stored, nil
	}
	srv.sys.setCtrl = func(pinDir string, modelID uint8, ctrl bpf.SysCtrl) error {
		if pinDir != defaultSysPinDir {
			t.Fatalf("unexpected pin dir %q", pinDir)
		}
		stored = ctrl
		return nil
	}
	r = callToolRPC(t, srv, 2, "sys_policy_set", map[string]any{
		"model_id":       1,
		"enforce_mode":   "signal-stop",
		"policy_mask":    7,
		"conf_threshold": 180,
		"eval_stride":    4,
	})
	text := toolResultText(t, r)
	if gotModel != 1 || gotPin != defaultSysPinDir {
		t.Fatalf("readCtrl not invoked as expected: model=%d pin=%q", gotModel, gotPin)
	}
	if stored.EnforceMode != bpf.SysEnforceSigStop || stored.PolicyMask != 7 ||
		stored.ConfThreshold != 180 || stored.EvalStride != 4 {
		t.Fatalf("ctrl not updated correctly: %+v", stored)
	}
	if stored.ActiveSlot != 3 || stored.ActiveModelID != 2 {
		t.Fatalf("untouched ctrl fields were overwritten: %+v", stored)
	}
	if !strings.Contains(text, `"enforce_mode":2`) && !strings.Contains(text, `"enforce_mode":"sigstop"`) {
		// SysCtrl JSON encodes EnforceMode as uint8; ensure result carries updated ctrl.
		t.Fatalf("unexpected sys_policy_set result: %s", text)
	}
	if !strings.Contains(auditMut.String(), `"target":"sys_policy_set"`) || !strings.Contains(auditMut.String(), `"status":"ok"`) {
		t.Fatalf("expected JSON audit entry for sys_policy_set, got: %s", auditMut.String())
	}

	// No fields -> invalid params.
	r = callToolRPC(t, srv, 3, "sys_policy_set", map[string]any{"model_id": 0})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 with no fields, got %+v", r)
	}
	// Invalid mode / bounds -> invalid params.
	r = callToolRPC(t, srv, 4, "sys_policy_set", map[string]any{"enforce_mode": "bogus"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for bogus mode, got %+v", r)
	}
	r = callToolRPC(t, srv, 5, "sys_policy_set", map[string]any{"conf_threshold": 300})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for out-of-range conf_threshold, got %+v", r)
	}
	r = callToolRPC(t, srv, 6, "sys_policy_set", map[string]any{"eval_stride": 0})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for eval_stride 0, got %+v", r)
	}
}

func TestMCPSysAllowlistReadVsMutatingOps(t *testing.T) {
	coord := newTestCoord(t)
	var audit bytes.Buffer
	var hookAudit bytes.Buffer
	ro := NewServerWithOptions(coord, ServerOptions{AuditLog: &hookAudit})
	var added []string
	var removed []string
	ro.sys.listAllowlist = func(pinDir string) (bpf.SysAllowlistSnapshot, error) {
		return bpf.SysAllowlistSnapshot{PIDs: []uint32{11}, Cgroups: []uint64{22}, Comms: []string{"bash"}}, nil
	}
	ro.sys.addAllowPID = func(pinDir string, pid uint32) error {
		added = append(added, "pid")
		return nil
	}
	ro.sys.delAllowPID = func(pinDir string, pid uint32) error {
		removed = append(removed, "pid")
		return nil
	}
	ro.sys.addAllowCgroup = func(pinDir string, cgid uint64) error {
		added = append(added, "cgroup")
		return nil
	}
	ro.sys.delAllowCgroup = func(pinDir string, cgid uint64) error {
		removed = append(removed, "cgroup")
		return nil
	}
	ro.sys.addAllowComm = func(pinDir string, comm string) error {
		added = append(added, "comm")
		return nil
	}
	ro.sys.delAllowComm = func(pinDir string, comm string) error {
		removed = append(removed, "comm")
		return nil
	}

	// list is allowed in read-only mode.
	r := callToolRPC(t, ro, 1, "sys_allowlist", map[string]any{"op": "list"})
	text := toolResultText(t, r)
	if !strings.Contains(text, `"pids":[11]`) || !strings.Contains(text, `"comms":["bash"]`) {
		t.Fatalf("unexpected allowlist list result: %s", text)
	}
	if len(added) != 0 || len(removed) != 0 {
		t.Fatalf("list must not mutate: added=%v removed=%v", added, removed)
	}

	// add/del are blocked in read-only mode.
	for i, args := range []map[string]any{
		{"op": "add", "pid": 123},
		{"op": "del", "pid": 123},
		{"op": "add", "cgroup_id": 456},
		{"op": "add", "comm": "bash"},
	} {
		r = callToolRPC(t, ro, 2+i, "sys_allowlist", args)
		msg := toolIsError(t, r)
		if !strings.Contains(msg, "allow-mutations") {
			t.Fatalf("expected read-only denial for %v, got %q (%+v)", args, msg, r)
		}
	}
	if len(added) != 0 || len(removed) != 0 {
		t.Fatalf("blocked ops must not mutate: added=%v removed=%v", added, removed)
	}
	if !strings.Contains(hookAudit.String(), `"target":"sys_allowlist"`) {
		t.Fatalf("expected audit entries for sys_allowlist calls, got: %s", hookAudit.String())
	}

	// Allowed mutations dispatch to the correct hooks.
	mut := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &audit})
	mut.sys.addAllowPID = ro.sys.addAllowPID
	mut.sys.delAllowPID = ro.sys.delAllowPID
	mut.sys.addAllowCgroup = ro.sys.addAllowCgroup
	mut.sys.delAllowCgroup = ro.sys.delAllowCgroup
	mut.sys.addAllowComm = ro.sys.addAllowComm
	mut.sys.delAllowComm = ro.sys.delAllowComm

	for i, args := range []map[string]any{
		{"op": "add", "pid": 123},
		{"op": "add", "cgroup_id": 456},
		{"op": "add", "comm": "python"},
		{"op": "del", "pid": 123},
		{"op": "del", "cgroup_id": 456},
		{"op": "del", "comm": "bash"},
	} {
		r = callToolRPC(t, mut, 10+i, "sys_allowlist", args)
		toolResultText(t, r)
	}
	if strings.Join(added, ",") != "pid,cgroup,comm" {
		t.Fatalf("unexpected add dispatch: %v", added)
	}
	if strings.Join(removed, ",") != "pid,cgroup,comm" {
		t.Fatalf("unexpected del dispatch: %v", removed)
	}

	// Exactly one selector is required; unknown op rejected.
	r = callToolRPC(t, mut, 20, "sys_allowlist", map[string]any{"op": "add", "pid": 1, "comm": "x"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for multiple selectors, got %+v", r)
	}
	r = callToolRPC(t, mut, 21, "sys_allowlist", map[string]any{"op": "add"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for no selector, got %+v", r)
	}
	r = callToolRPC(t, mut, 22, "sys_allowlist", map[string]any{"op": "bogus"})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for bogus op, got %+v", r)
	}
	if !strings.Contains(audit.String(), `"target":"sys_allowlist"`) {
		t.Fatalf("expected audit entries for allowed allowlist ops, got: %s", audit.String())
	}
}

func TestMCPSysAllowlistBinaryAndInodeSelectors(t *testing.T) {
	coord := newTestCoord(t)
	var roAudit bytes.Buffer
	ro := NewServerWithOptions(coord, ServerOptions{AuditLog: &roAudit})
	resolveKey := bpf.SysInodeKey{Dev: 5, Ino: 99}
	var resolved []string
	var added []bpf.SysInodeKey
	var removed []bpf.SysInodeKey
	ro.sys.resolveBinaryInode = func(path string) (bpf.SysInodeKey, error) {
		resolved = append(resolved, path)
		return resolveKey, nil
	}
	ro.sys.addAllowInode = func(pinDir string, key bpf.SysInodeKey) error {
		added = append(added, key)
		return nil
	}
	ro.sys.delAllowInode = func(pinDir string, key bpf.SysInodeKey) error {
		removed = append(removed, key)
		return nil
	}

	// Read-only mode rejects binary and dev+ino mutations before resolution.
	for i, args := range []map[string]any{
		{"op": "add", "binary": "/usr/bin/curl"},
		{"op": "del", "binary": "/usr/bin/curl"},
		{"op": "add", "dev": 7, "ino": 123},
		{"op": "del", "dev": 7, "ino": 123},
	} {
		r := callToolRPC(t, ro, 1+i, "sys_allowlist", args)
		if msg := toolIsError(t, r); !strings.Contains(msg, "allow-mutations") {
			t.Fatalf("expected read-only denial for %v, got %q (%+v)", args, msg, r)
		}
	}
	if len(resolved) != 0 || len(added) != 0 || len(removed) != 0 {
		t.Fatalf("read-only calls must not resolve or mutate: resolved=%v added=%v removed=%v", resolved, added, removed)
	}

	var audit bytes.Buffer
	mut := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &audit})
	mut.sys.resolveBinaryInode = ro.sys.resolveBinaryInode
	mut.sys.addAllowInode = ro.sys.addAllowInode
	mut.sys.delAllowInode = ro.sys.delAllowInode

	r := callToolRPC(t, mut, 10, "sys_allowlist", map[string]any{"op": "add", "binary": "/usr/bin/curl"})
	if text := toolResultText(t, r); !strings.Contains(text, `"binary":"/usr/bin/curl"`) || !strings.Contains(text, `"ino":99`) {
		t.Fatalf("unexpected binary add result: %s", text)
	}
	r = callToolRPC(t, mut, 11, "sys_allowlist", map[string]any{"op": "del", "binary": "/usr/bin/curl"})
	toolResultText(t, r)
	r = callToolRPC(t, mut, 12, "sys_allowlist", map[string]any{"op": "add", "dev": 7, "ino": 123})
	if text := toolResultText(t, r); !strings.Contains(text, `"dev":7`) || !strings.Contains(text, `"ino":123`) {
		t.Fatalf("unexpected dev+ino add result: %s", text)
	}
	r = callToolRPC(t, mut, 13, "sys_allowlist", map[string]any{"op": "del", "dev": 7, "ino": 123})
	toolResultText(t, r)

	if strings.Join(resolved, ",") != "/usr/bin/curl,/usr/bin/curl" {
		t.Fatalf("unexpected binary resolution calls: %v", resolved)
	}
	wantAdded := []bpf.SysInodeKey{resolveKey, {Dev: 7, Ino: 123}}
	if len(added) != 2 || added[0] != wantAdded[0] || added[1] != wantAdded[1] {
		t.Fatalf("unexpected inode adds: %+v", added)
	}
	if len(removed) != 2 || removed[0] != wantAdded[0] || removed[1] != wantAdded[1] {
		t.Fatalf("unexpected inode dels: %+v", removed)
	}

	// dev without ino is rejected, and selectors remain mutually exclusive.
	r = callToolRPC(t, mut, 20, "sys_allowlist", map[string]any{"op": "add", "dev": 7})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for dev without ino, got %+v", r)
	}
	r = callToolRPC(t, mut, 21, "sys_allowlist", map[string]any{"op": "add", "binary": "/bin/sh", "pid": 1})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for binary with pid, got %+v", r)
	}
}

func TestMCPSysQuarantine(t *testing.T) {
	coord := newTestCoord(t)
	var roAudit bytes.Buffer
	ro := NewServerWithOptions(coord, ServerOptions{AuditLog: &roAudit})
	var (
		sysAdded     []netip.Addr
		sysRemoved   []netip.Addr
		xdpAdded     []netip.Addr
		xdpRemoved   []netip.Addr
		lastScore    uint32
		lastTTL      time.Duration
		xdpListCalls int
	)
	ro.sys.listSuspectPeers = func(sysPinDir string) ([]bpf.SysSuspectPeerEntry, error) {
		return []bpf.SysSuspectPeerEntry{{IP: "203.0.113.9", Score: 250, Hits: 2}}, nil
	}
	ro.sys.listXDPQuarantine = func(xdpPinDir string) ([]bpf.XDPQuarantineEntry, error) {
		xdpListCalls++
		return []bpf.XDPQuarantineEntry{{PeerIP: "203.0.113.10", LastConf: 240, Verdict: 1}}, nil
	}
	ro.sys.addSuspectPeer = func(sysPinDir string, ip netip.Addr, score uint32, ttl time.Duration) error {
		sysAdded = append(sysAdded, ip)
		lastScore = score
		lastTTL = ttl
		return nil
	}
	ro.sys.removeSuspectPeer = func(sysPinDir string, ip netip.Addr) error {
		sysRemoved = append(sysRemoved, ip)
		return nil
	}
	ro.sys.quarantineXDPPeer = func(xdpPinDir string, ip net.IP, pred uint8, conf uint8) error {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			t.Fatalf("invalid xdp ip %v", ip)
		}
		xdpAdded = append(xdpAdded, addr.Unmap())
		return nil
	}
	ro.sys.unquarantineXDPPeer = func(xdpPinDir string, ip netip.Addr) error {
		xdpRemoved = append(xdpRemoved, ip)
		return nil
	}

	// list is read-only and allowed in default read-only mode.
	r := callToolRPC(t, ro, 1, "sys_quarantine", map[string]any{"op": "list"})
	text := toolResultText(t, r)
	if !strings.Contains(text, `"203.0.113.9"`) || !strings.Contains(text, `"203.0.113.10"`) {
		t.Fatalf("unexpected quarantine list result: %s", text)
	}
	if xdpListCalls != 1 {
		t.Fatalf("xdp list calls = %d, want 1", xdpListCalls)
	}
	if len(sysAdded)+len(sysRemoved)+len(xdpAdded)+len(xdpRemoved) != 0 {
		t.Fatalf("list must not mutate")
	}

	// add/remove are blocked in read-only mode.
	for i, args := range []map[string]any{
		{"op": "add", "ip": "203.0.113.7"},
		{"op": "remove", "ip": "203.0.113.7"},
	} {
		r = callToolRPC(t, ro, 2+i, "sys_quarantine", args)
		if msg := toolIsError(t, r); !strings.Contains(msg, "allow-mutations") {
			t.Fatalf("expected read-only denial for %v, got %q (%+v)", args, msg, r)
		}
	}
	if len(sysAdded)+len(sysRemoved)+len(xdpAdded)+len(xdpRemoved) != 0 {
		t.Fatalf("blocked ops must not mutate")
	}
	if !strings.Contains(roAudit.String(), `"target":"sys_quarantine"`) {
		t.Fatalf("expected audit entries for sys_quarantine calls, got: %s", roAudit.String())
	}

	// Mutating server allows add/remove and dispatches both targets.
	var audit bytes.Buffer
	mut := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &audit})
	mut.sys.addSuspectPeer = ro.sys.addSuspectPeer
	mut.sys.removeSuspectPeer = ro.sys.removeSuspectPeer
	mut.sys.quarantineXDPPeer = ro.sys.quarantineXDPPeer
	mut.sys.unquarantineXDPPeer = ro.sys.unquarantineXDPPeer

	r = callToolRPC(t, mut, 10, "sys_quarantine", map[string]any{
		"op": "add", "ip": "203.0.113.7", "ttl": "2m", "score": 200,
	})
	if out := toolResultText(t, r); !strings.Contains(out, `"ip":"203.0.113.7"`) || !strings.Contains(out, `"ttl":"2m0s"`) {
		t.Fatalf("unexpected add result: %s", out)
	}
	if len(sysAdded) != 1 || sysAdded[0] != netip.MustParseAddr("203.0.113.7") || lastScore != 200 || lastTTL != 2*time.Minute {
		t.Fatalf("unexpected sys add: added=%v score=%d ttl=%s", sysAdded, lastScore, lastTTL)
	}
	if len(xdpAdded) != 1 || xdpAdded[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("unexpected xdp add: %v", xdpAdded)
	}

	r = callToolRPC(t, mut, 11, "sys_quarantine", map[string]any{
		"op": "remove", "ip": "203.0.113.7", "target": "xdp",
	})
	toolResultText(t, r)
	if len(sysRemoved) != 0 {
		t.Fatalf("xdp-only remove must not touch sys map: %v", sysRemoved)
	}
	if len(xdpRemoved) != 1 || xdpRemoved[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("unexpected xdp remove: %v", xdpRemoved)
	}

	r = callToolRPC(t, mut, 12, "sys_quarantine", map[string]any{
		"op": "remove", "ip": "203.0.113.7", "target": "sys",
	})
	toolResultText(t, r)
	if len(sysRemoved) != 1 || sysRemoved[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("unexpected sys remove: %v", sysRemoved)
	}

	// Validation errors.
	for i, args := range []map[string]any{
		{"op": "add"},
		{"op": "add", "ip": "not-an-ip"},
		{"op": "add", "ip": "203.0.113.7", "ttl": "notaduration"},
		{"op": "add", "ip": "203.0.113.7", "target": "bogus"},
		{"op": "bogus"},
	} {
		r = callToolRPC(t, mut, 20+i, "sys_quarantine", args)
		if r.Error == nil || r.Error.Code != -32602 {
			t.Fatalf("expected -32602 for %v, got %+v", args, r)
		}
	}
}

func TestMCPSwarmBlobSyncSysModelKind(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := swarm.NewCoordinator([]swarm.NodeEndpoint{{Name: "n1", Addr: pc.LocalAddr().String()}}, k0, k1, 50*time.Millisecond, 0)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	t.Cleanup(func() { _ = coord.Close() })

	var audit bytes.Buffer
	mut := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &audit})

	// sys_model with an explicit name is accepted and dispatched (no peer reply expected).
	r := callToolRPC(t, mut, 1, "swarm_blob_sync", map[string]any{
		"source_node": "n1",
		"kind":        "sys_model",
		"path":        "v2_sys_model.json",
		"model_id":    1,
	})
	toolResultText(t, r)

	// Verify the captured UDP frame carries the exact sys_model binary operand.
	raw := make([]byte, 2048)
	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, _, err := pc.ReadFromUDP(raw)
	if err != nil {
		t.Fatalf("read captured frame: %v", err)
	}
	frame, err := wire.UnmarshalV2(raw[:n])
	if err != nil {
		t.Fatalf("UnmarshalV2: %v", err)
	}
	if frame.Opcode != wire.V2OpSwarmIntent || frame.BatchLen != wire.SwarmSubopBlobSync {
		t.Fatalf("unexpected frame opcode/subop: op=0x%02x subop=%d", frame.Opcode, frame.BatchLen)
	}
	opLen := int(binary.BigEndian.Uint16(frame.Body[12:14]))
	if opLen <= 0 || wire.SwarmOperandOffset+opLen > len(frame.Body) {
		t.Fatalf("invalid operand length %d", opLen)
	}
	key, val, err := wire.DecodeBinaryOperand(frame.Body[wire.SwarmOperandOffset : wire.SwarmOperandOffset+opLen])
	if err != nil {
		t.Fatalf("DecodeBinaryOperand: %v", err)
	}
	if string(key) != "sys_model:v2_sys_model.json" || !bytes.Equal(val, []byte{1}) {
		t.Fatalf("unexpected sys_model operand: key=%q val=%v", key, val)
	}

	// sys_model without a path falls back to the bare operand key.
	r = callToolRPC(t, mut, 2, "swarm_blob_sync", map[string]any{
		"source_node": "n1",
		"kind":        "sys_model",
	})
	toolResultText(t, r)
	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, _, err = pc.ReadFromUDP(raw)
	if err != nil {
		t.Fatalf("read captured bare-key frame: %v", err)
	}
	frame, err = wire.UnmarshalV2(raw[:n])
	if err != nil {
		t.Fatalf("UnmarshalV2 bare key: %v", err)
	}
	opLen = int(binary.BigEndian.Uint16(frame.Body[12:14]))
	key, val, err = wire.DecodeBinaryOperand(frame.Body[wire.SwarmOperandOffset : wire.SwarmOperandOffset+opLen])
	if err != nil {
		t.Fatalf("DecodeBinaryOperand bare key: %v", err)
	}
	if string(key) != "sys_model" || !bytes.Equal(val, []byte{0}) {
		t.Fatalf("unexpected bare sys_model operand: key=%q val=%v", key, val)
	}

	// sys_model model_id must stay within SysMaxModels.
	r = callToolRPC(t, mut, 3, "swarm_blob_sync", map[string]any{
		"source_node": "n1",
		"kind":        "sys_model",
		"path":        "v2_sys_model.json",
		"model_id":    4,
	})
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for sys_model model_id out of range, got %+v", r)
	}

	// Read-only mode still blocks sys_model blob sync.
	ro := NewServerWithOptions(coord, ServerOptions{AuditLog: &audit})
	r = callToolRPC(t, ro, 4, "swarm_blob_sync", map[string]any{
		"source_node": "n1",
		"kind":        "sys_model",
		"path":        "v2_sys_model.json",
	})
	if msg := toolIsError(t, r); !strings.Contains(msg, "allow-mutations") {
		t.Fatalf("expected read-only denial for sys_model blob sync, got %q (%+v)", msg, r)
	}
}

func TestMCPSysCGPolicy(t *testing.T) {
	coord := newTestCoord(t)
	var roAudit bytes.Buffer
	ro := NewServerWithOptions(coord, ServerOptions{AuditLog: &roAudit})
	var (
		setCalls    []uint64
		removeCalls []uint64
		lastPol     bpf.SysCgroupPolicy
	)
	ro.sys.listCgroupPolicies = func(pinDir string) ([]bpf.SysCgroupPolicyEntry, error) {
		return []bpf.SysCgroupPolicyEntry{{
			CgroupID: 111,
			Policy:   bpf.SysCgroupPolicy{PolicyMask: 0xFE, EnforceMode: bpf.SysEnforceAudit, ModelID: 2, ConfThreshold: 220},
		}}, nil
	}
	ro.sys.setCgroupPolicy = func(pinDir string, cgroupID uint64, pol bpf.SysCgroupPolicy) error {
		setCalls = append(setCalls, cgroupID)
		lastPol = pol
		return nil
	}
	ro.sys.removeCgroupPolicy = func(pinDir string, cgroupID uint64) error {
		removeCalls = append(removeCalls, cgroupID)
		return nil
	}
	ro.sys.resolveCgroupID = func(spec string) (uint64, error) {
		switch spec {
		case "/sys/fs/cgroup/demo":
			return 222, nil
		default:
			return 111, nil
		}
	}

	// list is read-only and allowed in default read-only mode.
	r := callToolRPC(t, ro, 1, "sys_cg_policy", map[string]any{"op": "list"})
	text := toolResultText(t, r)
	if !strings.Contains(text, `"cgroup_id":111`) || !strings.Contains(text, `"model_id":2`) {
		t.Fatalf("unexpected cgroup policy list result: %s", text)
	}
	if len(setCalls) != 0 || len(removeCalls) != 0 {
		t.Fatalf("list must not mutate: set=%v remove=%v", setCalls, removeCalls)
	}

	// set/remove are blocked in read-only mode.
	for i, args := range []map[string]any{
		{"op": "set", "cgroup": "111", "model_id": 1},
		{"op": "remove", "cgroup": "/sys/fs/cgroup/demo"},
	} {
		r = callToolRPC(t, ro, 2+i, "sys_cg_policy", args)
		if msg := toolIsError(t, r); !strings.Contains(msg, "allow-mutations") {
			t.Fatalf("expected read-only denial for %v, got %q (%+v)", args, msg, r)
		}
	}
	if len(setCalls) != 0 || len(removeCalls) != 0 {
		t.Fatalf("blocked ops must not mutate: set=%v remove=%v", setCalls, removeCalls)
	}
	if !strings.Contains(roAudit.String(), `"target":"sys_cg_policy"`) {
		t.Fatalf("expected audit entries for sys_cg_policy calls, got: %s", roAudit.String())
	}

	// Allowed mutations dispatch to hooks.
	var audit bytes.Buffer
	mut := NewServerWithOptions(coord, ServerOptions{AllowMutations: true, AuditLog: &audit})
	mut.sys.listCgroupPolicies = ro.sys.listCgroupPolicies
	mut.sys.setCgroupPolicy = ro.sys.setCgroupPolicy
	mut.sys.removeCgroupPolicy = ro.sys.removeCgroupPolicy
	mut.sys.resolveCgroupID = ro.sys.resolveCgroupID

	r = callToolRPC(t, mut, 10, "sys_cg_policy", map[string]any{
		"op": "set", "cgroup": 111, "model_id": 3, "enforce": "signal-kill", "policy_mask": 0x0E, "conf_threshold": 200,
	})
	out := toolResultText(t, r)
	if !strings.Contains(out, `"cgroup_id":111`) || !strings.Contains(out, `"model_id":3`) {
		t.Fatalf("unexpected set result: %s", out)
	}
	if len(setCalls) != 1 || setCalls[0] != 111 {
		t.Fatalf("unexpected set calls: %v", setCalls)
	}
	if lastPol.ModelID != 3 || lastPol.EnforceMode != bpf.SysEnforceSigKill || lastPol.PolicyMask != 0x0E || lastPol.ConfThreshold != 200 {
		t.Fatalf("unexpected policy stored: %+v", lastPol)
	}

	r = callToolRPC(t, mut, 11, "sys_cg_policy", map[string]any{
		"op": "remove", "cgroup": "/sys/fs/cgroup/demo",
	})
	toolResultText(t, r)
	if len(removeCalls) != 1 || removeCalls[0] != 222 {
		t.Fatalf("unexpected remove calls: %v", removeCalls)
	}

	// Validation errors.
	for i, args := range []map[string]any{
		{"op": "bogus"},
		{"op": "set"},
		{"op": "set", "cgroup": "111", "model_id": 4},
		{"op": "set", "cgroup": "111", "conf_threshold": 300},
		{"op": "set", "cgroup": "111", "enforce": "bogus"},
	} {
		r = callToolRPC(t, mut, 20+i, "sys_cg_policy", args)
		if r.Error == nil || r.Error.Code != -32602 {
			t.Fatalf("expected -32602 for %v, got %+v", args, r)
		}
	}
}
