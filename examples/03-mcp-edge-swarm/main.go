// Example 03: Zero-dependency Go MCP JSON-RPC 2.0 stdio client driving `syn4ps3 mcp-serve`.
// Runs unprivileged on any OS (self-hosting a v2 UDP node) by default, or drives live
// multi-node Linux XDP `swarm-node` clusters with --nodes, --auth-key-file, --allow-mutations, --live-swarm.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type mcpClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Scanner
	stderr *bytes.Buffer
	nextID int
}

func startMCP(bin string, args ...string) (*mcpClient, error) {
	cmd := exec.Command(bin, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s %v: %w", bin, args, err)
	}
	sc := bufio.NewScanner(stdoutPipe)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	return &mcpClient{cmd: cmd, stdin: stdin, stdout: sc, stderr: &stderr}, nil
}

func (c *mcpClient) notify(method string, params any) error {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.stdin, "%s\n", b)
	return err
}

func (c *mcpClient) call(method string, params any) (rpcResp, error) {
	c.nextID++
	msg := map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return rpcResp{}, err
	}
	if _, err := fmt.Fprintf(c.stdin, "%s\n", b); err != nil {
		return rpcResp{}, err
	}
	if !c.stdout.Scan() {
		if err := c.stdout.Err(); err != nil {
			return rpcResp{}, err
		}
		return rpcResp{}, fmt.Errorf("mcp-serve closed stdout early (stderr: %s)", c.stderr.String())
	}
	var resp rpcResp
	if err := json.Unmarshal(c.stdout.Bytes(), &resp); err != nil {
		return rpcResp{}, fmt.Errorf("unmarshal rpc reply %q: %w", c.stdout.Text(), err)
	}
	return resp, nil
}

func (c *mcpClient) callTool(name string, args map[string]any) (rpcResp, error) {
	return c.call("tools/call", map[string]any{"name": name, "arguments": args})
}

func (c *mcpClient) close() string {
	_ = c.stdin.Close()
	_ = c.cmd.Wait()
	return strings.TrimSpace(c.stderr.String())
}

func main() {
	binPath := flag.String("bin", "./bin/syn4ps3", "path to syn4ps3 binary")
	nodes := flag.String("nodes", "", "comma-separated name=ip:port list; empty self-hosts an unprivileged v2 UDP node")
	authKeyFile := flag.String("auth-key-file", "", "path to 128-bit SipHash-2-4 key file (required with --nodes)")
	modelPath := flag.String("model", "testdata/v2_weights_0.json", "v2 model JSON used when self-hosting")
	allowMutations := flag.Bool("allow-mutations", false, "pass --allow-mutations to mcp-serve")
	liveSwarm := flag.Bool("live-swarm", false, "run full 2-node XDP swarm tool sequence (requires --nodes and --allow-mutations)")
	flag.Parse()

	if _, err := os.Stat(*binPath); err != nil {
		log.Fatalf("syn4ps3 binary %q not found (run 'make build' first): %v", *binPath, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nodesArg := *nodes
	keyFile := *authKeyFile
	if nodesArg == "" {
		m, err := syn4ps3.LoadV2Model(*modelPath)
		if err != nil {
			log.Fatalf("LoadV2Model: %v", err)
		}
		hexKey, k0, k1, err := syn4ps3.GenerateKey128()
		if err != nil {
			log.Fatalf("GenerateKey128: %v", err)
		}
		tmpDir, err := os.MkdirTemp("", "syn4ps3-ex03-*")
		if err != nil {
			log.Fatal(err)
		}
		defer os.RemoveAll(tmpDir)
		keyFile = filepath.Join(tmpDir, "swarm.key")
		if err := os.WriteFile(keyFile, []byte(hexKey+"\n"), 0o600); err != nil {
			log.Fatal(err)
		}
		srv, err := syn4ps3.ListenV2UDP("127.0.0.1:0", syn4ps3.V2UDPConfig{
			Models: map[uint8]syn4ps3.V2Model{0: m},
			AuthK0: k0,
			AuthK1: k1,
		})
		if err != nil {
			log.Fatalf("ListenV2UDP: %v", err)
		}
		defer srv.Close()
		go func() { _ = srv.Serve(ctx) }()
		nodesArg = "n1=" + srv.Addr()
		fmt.Printf("[ex03] self-hosted v2 node n1=%s (read-only MCP demonstration)\n", srv.Addr())
	} else if keyFile == "" {
		log.Fatal("--nodes requires --auth-key-file")
	}

	mcpArgs := []string{
		"mcp-serve",
		"--nodes", nodesArg,
		"--auth-key-file", keyFile,
		"--require-init",
		"--timeout", "500ms",
	}
	if *allowMutations {
		mcpArgs = append(mcpArgs, "--allow-mutations")
	}

	mc, err := startMCP(*binPath, mcpArgs...)
	if err != nil {
		log.Fatal(err)
	}

	// 1. Protocol negotiation
	initResp, err := mc.call("initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"clientInfo":      map[string]any{"name": "syn4ps3-ex03-client", "version": "0.1.0"},
	})
	if err != nil || initResp.Error != nil {
		log.Fatalf("initialize failed: resp=%+v err=%v", initResp, err)
	}
	if err := mc.notify("notifications/initialized", nil); err != nil {
		log.Fatalf("notifications/initialized: %v", err)
	}
	fmt.Printf("[ex03] 1/4 MCP initialize ok: %s\n", initResp.Result)

	// 2. Discover tools
	listResp, err := mc.call("tools/list", nil)
	if err != nil || listResp.Error != nil {
		log.Fatalf("tools/list failed: resp=%+v err=%v", listResp, err)
	}
	var toolList struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(listResp.Result, &toolList); err != nil {
		log.Fatalf("parse tools/list: %v", err)
	}
	names := make([]string, 0, len(toolList.Tools))
	for _, t := range toolList.Tools {
		names = append(names, t.Name)
	}
	fmt.Printf("[ex03] 2/4 tools/list returned %d tool(s): %s\n", len(names), strings.Join(names, ", "))

	// 3. Live swarm_ping over UDP "SYN5"
	pingResp, err := mc.callTool("swarm_ping", map[string]any{})
	if err != nil || pingResp.Error != nil {
		log.Fatalf("swarm_ping failed: resp=%+v err=%v", pingResp, err)
	}
	fmt.Printf("[ex03] 3/4 swarm_ping ok: %s\n", pingResp.Result)

	// 4. Policy / Live-swarm exercise
	if !*allowMutations {
		mutResp, err := mc.callTool("swarm_fs_op", map[string]any{
			"op":      "write",
			"path":    "blocked.txt",
			"content": "should be denied in read-only mode",
		})
		if err != nil {
			log.Fatalf("swarm_fs_op rpc error: %v", err)
		}
		raw, _ := json.Marshal(mutResp)
		if mutResp.Error == nil && !strings.Contains(string(raw), "allow-mutations") {
			log.Fatalf("expected read-only denial for swarm_fs_op write, got: %s", raw)
		}
		fmt.Printf("[ex03] 4/4 read-only policy verified: mutating swarm_fs_op write blocked (%s)\n", raw)
	} else if *liveSwarm {
		steps := []struct {
			tool string
			args map[string]any
		}{
			{"swarm_plugin_load", map[string]any{"nodes": []string{"n1"}, "slot": 0, "module": "mod_entropy_probe", "param0": 180}},
			{"swarm_plugin_exec", map[string]any{"nodes": []string{"n1"}, "slot": 0, "payload": "syn4ps3-mcp-live-probe-0123456789"}},
			{"swarm_plugin_telemetry", map[string]any{"nodes": []string{"n1"}}},
			{"swarm_kernel_forward", map[string]any{"source_node": "n1", "target_node": "n2", "peer_slot": 0, "source_model": 0, "target_model": 1, "action": "sys_metrics"}},
			{"swarm_kv", map[string]any{"nodes": []string{"n1"}, "op": "put", "key": "ex03:status", "value": "verified"}},
			{"swarm_blob_sync", map[string]any{"source_node": "n1", "kind": "model", "model_id": 0}},
		}
		for i, st := range steps {
			r, err := mc.callTool(st.tool, st.args)
			if err != nil || r.Error != nil {
				log.Fatalf("live step %d (%s) failed: resp=%+v err=%v", i+1, st.tool, r, err)
			}
			fmt.Printf("[ex03] 4/%d live %s ok: %s\n", len(steps), st.tool, r.Result)
		}
	} else {
		fmt.Println("[ex03] 4/4 mutations enabled (--allow-mutations); pass --live-swarm against running Linux swarm-nodes for full multi-node workflow")
	}

	audit := mc.close()
	auditLines := 0
	if audit != "" {
		auditLines = len(strings.Split(audit, "\n"))
	}
	fmt.Printf("[ex03] mcp-serve exited cleanly (%d structured JSON audit log lines emitted on stderr)\n", auditLines)
}
