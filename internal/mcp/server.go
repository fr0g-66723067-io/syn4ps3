package mcp

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/swarm"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// Server exposes the syn4ps3 XDP neural swarm to any LLM via MCP JSON-RPC 2.0 over stdio.
type Server struct {
	coord *swarm.Coordinator
}

func NewServer(coord *swarm.Coordinator) *Server {
	return &Server{coord: coord}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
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

// ServeStdio reads newline-delimited JSON-RPC 2.0 MCP requests from r and writes responses to w.
func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: fmt.Sprintf("parse error: %v", err)},
			})
			continue
		}
		// Notifications have no id and require no response
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.handleRequest(req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handleRequest(req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "syn4ps3-xdp-swarm",
					"version": "2.0.0",
				},
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolSpecs()},
		}

	case "tools/call":
		var p toolCallParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("invalid params: %v", err)},
			}
		}
		payload, err := s.callTool(p.Name, p.Arguments)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
				},
			}
		}
		raw, _ := json.Marshal(payload)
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
			Description: "Harvest real Linux kernel /proc telemetry quantized into 64-D int8 latent vectors from swarm nodes.",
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
			Description: "Stream a multi-KB binary blob (sandboxed file) or live 2,928-byte quantized v2_model from source_node to all peer nodes over SipHash-signed chunked SYNK frames, atomically hot-swapping received models.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"source_node", "kind"},
				"properties": map[string]any{
					"source_node": map[string]any{"type": "string"},
					"kind":        map[string]any{"type": "string", "enum": []string{"model", "file"}},
					"model_id":    map[string]any{"type": "integer", "default": 0},
					"path":        map[string]any{"type": "string"},
				},
			},
		},
	}
}

func (s *Server) callTool(name string, rawArgs json.RawMessage) (any, error) {
	switch name {
	case "swarm_ping":
		var a struct {
			Nodes []string `json:"nodes"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		return s.coord.PingAll(a.Nodes)

	case "swarm_dispatch_latent":
		var a struct {
			Nodes     []string `json:"nodes"`
			Action    string   `json:"action"`
			LatentVec []int    `json:"latent_vec"`
			Key       string   `json:"key"`
			Value     string   `json:"value"`
			Subop     uint8    `json:"subop"`
			ModelID   uint8    `json:"model_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		var latent [wire.V2InDim]int8
		if len(a.LatentVec) == wire.V2InDim {
			for i := 0; i < wire.V2InDim; i++ {
				latent[i] = int8(a.LatentVec[i])
			}
		} else if a.Action != "" {
			act, err := nn.ParseSwarmAction(a.Action)
			if err != nil {
				return nil, err
			}
			latent = nn.EncodeLatentIntent(act, 0, 0)
		} else {
			return nil, fmt.Errorf("provide either 64-element latent_vec or action")
		}
		var operand []byte
		if a.Key != "" || a.Value != "" {
			var err error
			operand, err = wire.EncodeBinaryOperand([]byte(a.Key), []byte(a.Value))
			if err != nil {
				return nil, err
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
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		var act uint8
		switch a.Op {
		case "stat":
			act = nn.SwarmActFSStat
		case "write":
			act = nn.SwarmActFSWrite
		case "read":
			act = nn.SwarmActFSRead
		case "list":
			act = nn.SwarmActFSList
		default:
			return nil, fmt.Errorf("unsupported fs op %q", a.Op)
		}
		operand, err := wire.EncodeBinaryOperand([]byte(a.Path), []byte(a.Content))
		if err != nil {
			return nil, err
		}
		return s.coord.DispatchLatent(a.Nodes, 0, 0, nn.EncodeLatentIntent(act, 0, 0), operand)

	case "swarm_sys_metrics":
		var a struct {
			Nodes []string `json:"nodes"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		return s.coord.DispatchLatent(a.Nodes, 0, 0, nn.EncodeLatentIntent(nn.SwarmActSysMetrics, 0, 0), nil)

	case "swarm_kv":
		var a struct {
			Nodes []string `json:"nodes"`
			Op    string   `json:"op"`
			Key   string   `json:"key"`
			Value string   `json:"value"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Op == "digest" {
			return s.coord.KVDigest(a.Nodes)
		}
		var subop uint8
		switch a.Op {
		case "get":
			subop = wire.SwarmSubopKVGet
		case "put":
			subop = wire.SwarmSubopKVPut
		case "del":
			subop = wire.SwarmSubopKVDel
		default:
			return nil, fmt.Errorf("unsupported kv op %q (use get, put, del, digest)", a.Op)
		}
		operand, err := wire.EncodeBinaryOperand([]byte(a.Key), []byte(a.Value))
		if err != nil {
			return nil, err
		}
		return s.coord.DispatchLatent(a.Nodes, 0, subop, nn.EncodeLatentIntent(nn.SwarmActKVState, 0, 0), operand)

	case "swarm_latent_relay":
		var a struct {
			SourceNode   string `json:"source_node"`
			TargetNode   string `json:"target_node"`
			SourceAction string `json:"source_action"`
			Path         string `json:"path"`
			TargetModel  uint8  `json:"target_model"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.SourceAction == "" {
			a.SourceAction = "sys_metrics"
		}
		act, err := nn.ParseSwarmAction(a.SourceAction)
		if err != nil {
			return nil, err
		}
		var operand []byte
		if a.Path != "" {
			operand, err = wire.EncodeBinaryOperand([]byte(a.Path), nil)
			if err != nil {
				return nil, err
			}
		}
		return s.coord.LatentRelay(a.SourceNode, a.TargetNode, 0, a.TargetModel, act, operand)

	case "swarm_plugin_load":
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
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.LoadPluginWithAdapt(a.Nodes, a.Slot, a.Module, a.Param0, a.Param1, a.AdaptThresh, a.AdaptStep, a.Param2)

	case "swarm_plugin_unload":
		var a struct {
			Nodes []string `json:"nodes"`
			Slot  uint8    `json:"slot"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.UnloadPlugin(a.Nodes, a.Slot)

	case "swarm_plugin_exec":
		var a struct {
			Nodes      []string `json:"nodes"`
			Slot       uint8    `json:"slot"`
			Payload    string   `json:"payload"`
			PayloadHex string   `json:"payload_hex"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		var data []byte
		if a.PayloadHex != "" {
			var err error
			data, err = hex.DecodeString(a.PayloadHex)
			if err != nil {
				return nil, fmt.Errorf("decode payload_hex: %w", err)
			}
		} else {
			data = []byte(a.Payload)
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
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.LockOp(a.Nodes, a.Op, a.Lock, a.TTLMS, a.Token)

	case "swarm_plugin_telemetry":
		var a struct {
			Nodes []string `json:"nodes"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		return s.coord.PluginTelemetry(a.Nodes)

	case "swarm_adapt":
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
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.AdaptControl(a.Nodes, a.Mode, a.Slot, a.AdaptThresh, a.AdaptStep, a.TargetClass, a.BiasDelta, a.ConfStep)

	case "swarm_kernel_forward":
		var a struct {
			SourceNode  string `json:"source_node"`
			TargetNode  string `json:"target_node"`
			PeerSlot    uint8  `json:"peer_slot"`
			SourceModel uint8  `json:"source_model"`
			TargetModel uint8  `json:"target_model"`
			Action      string `json:"action"`
			LatentVec   []int  `json:"latent_vec"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		var latent [wire.V2InDim]int8
		if len(a.LatentVec) == wire.V2InDim {
			for i := 0; i < wire.V2InDim; i++ {
				latent[i] = int8(a.LatentVec[i])
			}
		} else {
			if a.Action == "" {
				a.Action = "sys_metrics"
			}
			act, err := nn.ParseSwarmAction(a.Action)
			if err != nil {
				return nil, err
			}
			latent = nn.EncodeLatentIntent(act, 0, 0)
		}
		return s.coord.KernelForward(a.SourceNode, a.TargetNode, a.PeerSlot, a.SourceModel, a.TargetModel, latent)

	case "swarm_blob_sync":
		var a struct {
			SourceNode string `json:"source_node"`
			Kind       string `json:"kind"`
			ModelID    uint8  `json:"model_id"`
			Path       string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.coord.BlobSync(a.SourceNode, a.Kind, a.Path, a.ModelID)

	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}
