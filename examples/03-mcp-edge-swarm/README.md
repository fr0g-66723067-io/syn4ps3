# Example 03: MCP-Driven Edge Swarm Client

Demonstrates programmatic **MCP JSON-RPC 2.0** integration with `syn4ps3 mcp-serve` over stdio—covering protocol negotiation (`2025-03-26`), read-only default policy enforcement, structured audit logs, live `swarm_ping` over `"SYN5"` UDP, and optional full multi-node Linux XDP swarm orchestration (`swarm_plugin_load`, `swarm_plugin_exec`, `swarm_kernel_forward`, `swarm_kv`, `swarm_blob_sync`).

## Quick Run (Any OS, Unprivileged Read-Only Policy Proof)

```bash
make build
go run ./examples/03-mcp-edge-swarm
```

In default self-hosted mode, `main.go`:
1. Starts an unprivileged in-process `syn4ps3.ListenV2UDP` node (`n1`) with an ephemeral `0600` 128-bit SipHash-2-4 key.
2. Spawns `./bin/syn4ps3 mcp-serve --nodes n1=<addr> --auth-key-file <key> --require-init` (default read-only policy).
3. Performs `initialize` + `notifications/initialized`, inspects `tools/list`, executes a live `swarm_ping` over UDP `"SYN5"`, and verifies that a mutating `swarm_fs_op write` call is denied by the read-only policy and recorded in `mcp-serve`'s JSON audit log on `stderr`.

## Live 2-Node Linux XDP Swarm Mode

Run the self-contained privileged Linux netns demo (spins up 2 native `XDPDriverMode` `swarm-node`s, drives all 6 live MCP tools through this client, and scrapes Prometheus `/metrics` from Node 1):

```bash
sudo ./examples/03-mcp-edge-swarm/run_live_xdp.sh
```

Or target two existing running Linux `swarm-node` workers:

```bash
go run ./examples/03-mcp-edge-swarm \
  --bin ./bin/syn4ps3 \
  --nodes n1=10.99.7.2:9998,n2=10.99.8.2:9998 \
  --auth-key-file /etc/syn4ps3/swarm.key \
  --allow-mutations \
  --live-swarm
```

In `--live-swarm` mode, the client drives:
- `tools/list` (confirming all 14 MCP tools are enabled)
- `swarm_ping` across `n1` and `n2`
- `swarm_plugin_load` (`slot=0`, `mod_entropy_probe`) + `swarm_plugin_exec` + `swarm_plugin_telemetry`
- `swarm_kernel_forward` (`n1 -> n2` zero-copy XDP-to-XDP `bpf_fib_lookup`)
- `swarm_kv` (`put` on `n1`, `digest` convergence check)
- `swarm_blob_sync` (streaming live 2,928-byte `model_id=0` over signed `"SYNK"` chunks)

## MCP Host Configuration (Claude Desktop / Generic MCP Client)

```json
{
  "mcpServers": {
    "syn4ps3-swarm": {
      "command": "/usr/local/bin/syn4ps3",
      "args": [
        "mcp-serve",
        "--nodes", "n1=10.99.7.2:9998,n2=10.99.8.2:9998",
        "--auth-key-file", "/etc/syn4ps3/swarm.key",
        "--require-init"
      ]
    }
  }
}
```

Add `"--allow-mutations"` (or `"--tools", "swarm_ping,swarm_plugin_telemetry,swarm_kv"`) only when granting write/actuation privileges.
