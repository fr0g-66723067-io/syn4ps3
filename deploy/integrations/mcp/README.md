# syn4ps3 MCP Agent Integration Pack

Registers the `syn4ps3` MCP stdio server for MCP-compatible AI agents and documents the
defensive investigation and autonomous containment workflow across all 20
`syn4ps3` MCP tools.

## Registration

Use [`syn4ps3-mcp-config.json`](syn4ps3-mcp-config.json) as the MCP server
configuration template. It defines two profiles:

- **`syn4ps3` (read-only default)** — `syn4ps3 mcp-serve --nodes ... --auth-key-file
  ... --sys-pin-dir /sys/fs/bpf/syn4ps3_sys --require-init --audit-log=true`.
  Always-mutating tools (`swarm_dispatch_latent`, `swarm_plugin_load`,
  `swarm_plugin_unload`, `swarm_adapt`, `swarm_blob_sync`, `sys_policy_set`) are
  hidden and mutating ops fail closed.
- **`syn4ps3-mutations` (`--allow-mutations`)** — explicitly opts in to mutating
  tools/ops; narrow with `--tools` for least privilege.

All 20 tools documented in the config match `internal/mcp/server.go`:

- Swarm (14): `swarm_ping`, `swarm_dispatch_latent`, `swarm_fs_op`,
  `swarm_sys_metrics`, `swarm_kv`, `swarm_latent_relay`, `swarm_plugin_load`,
  `swarm_plugin_unload`, `swarm_plugin_exec`, `swarm_lock`,
  `swarm_plugin_telemetry`, `swarm_adapt`, `swarm_kernel_forward`,
  `swarm_blob_sync`
- Sys (6): `sys_stats`, `sys_procs`, `sys_policy_set`, `sys_allowlist`,
  `sys_quarantine`, `sys_cg_policy`

Point your MCP client at the server entry, replacing the placeholder
`--nodes`, key path, and pin directory with your cluster values. Keep the
read-only profile as the default; grant the mutation profile only to the
containment agent role.

## Defensive investigation workflow (read-only profile)

1. **Triage telemetry** — call `sys_stats` to read live event/eval/alert
   counters, LSM deny counts, credential-drift and memory-anomaly totals, and the
   current enforcement mode on the node.
2. **Inspect processes** — call `sys_procs` (e.g. `{"limit": 50}`) to list live
   tracked processes with cgroup IDs, comms, and binary inode hints.
3. **Correlate swarm context** — use `swarm_plugin_telemetry` and
   `swarm_sys_metrics` to check in-kernel plugin state and node-level kernel
   telemetry, and `swarm_ping` to confirm mesh liveness.
4. **Check existing exclusions/quarantines** — call `sys_allowlist` with
   `{"op": "list"}`, `sys_quarantine` with `{"op": "list"}`, and `sys_cg_policy`
   with `{"op": "list"}` before proposing changes so you do not re-quarantine a
   known-good peer or overwrite an existing per-cgroup policy.

## Autonomous containment workflow (mutation profile)

1. **Scope enforcement per workload** — call `sys_cg_policy` with
   `{"op": "set", "cgroup": "/kubepods.slice/.../pod...", "model_id": 0,
   "enforce": "lsm", "conf_threshold": 220}` (or `"audit"` for observe-only) to
   route a suspicious pod/cgroup to a stricter model and enforcement mode.
2. **Allowlist trusted binaries** — call `sys_allowlist` with
   `{"op": "add", "binary": "/usr/bin/...", "comm": "..."}` to suppress known
   false positives by `(dev, ino)` inode key.
3. **Contain a tainted peer** — call `sys_quarantine` with
   `{"op": "add", "ip": "10.0.0.50", "target": "both", "ttl": "5m",
   "score": 250}` to apply bidirectional sys↔XDP peer quarantine with TTL;
   remove with `"op": "remove"` after remediation.
4. **Adjust global policy** — call `sys_policy_set` to change enforcement mode
   (`audit`/`lsm`/`sigstop`/`sigkill`), `policy_mask`, `conf_threshold`, or
   `eval_stride` when the containment requires a node-wide response.
5. **Roll out a verified sys model** — stage the signed `"SYNS"` v2 sys model on
   one node and call `swarm_blob_sync` with
   `{"source_node": "node-1", "kind": "sys_model", "model_id": 0}` to stream and
   atomically hot-swap it across peers (subject to each peer's
   `--sys-model-pubkey` and `--sys-min-epoch` fail-closed checks).
6. **Verify** — re-run `sys_stats`, `sys_procs`, and `sys_cg_policy` `list` to
   confirm the containment took effect; audit records from `--audit-log=true`
   capture every tool call on stderr.

All containment actions are reversible (`sys_quarantine remove`, `sys_allowlist
del`, `sys_cg_policy remove`, `sys_policy_set` back to `audit`). Prefer
per-cgroup `sys_cg_policy` over global `sys_policy_set` to limit blast radius.
