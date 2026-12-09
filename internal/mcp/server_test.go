package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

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
	// With AllowMutations=true, all 14 tools (including swarm_blob_sync) are advertised.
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
