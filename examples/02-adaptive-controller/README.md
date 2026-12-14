# Example 02: Closed-Loop Adaptive Go Controller

Demonstrates a pure-Go (`pkg/syn4ps3`) closed-loop **Observe -> Decide -> Act** controller communicating over `"SYN5"` UDP with domain-separated SipHash-2-4 authentication and atomic double-buffered model updates:

1. **Observe**: queries `PingV2` and classifies live 64-D telemetry vectors via `InferV2` / `PolicyEnforceV2`.
2. **Policy Update**: tightens `policy_mask`, `conf_threshold`, and `eval_stride` via authenticated `PolicySetV2` (verifying the full-reply SipHash-2-4 MAC) and confirms immediate enforcement (`XDP_DROP` semantics on the newly blocked class).
3. **Online Weight Adaptation**: applies an authenticated Layer-3 neuron micro-update via `WeightDeltaV2`, atomically flipping `active_slot` (`0 -> 1`) without dropping packets, and verifies the post-update logit shift.
4. **Anti-Replay Proof**: confirms replaying an already-accepted `update_seq` is rejected, while the next monotonic `FlowResetV2` succeeds.

## Quick Run (Any OS, Unprivileged)

```bash
go run ./examples/02-adaptive-controller
```

## Target a Standalone CLI Server or Linux XDP `v2-serve`

```bash
# Generate a 128-bit SipHash-2-4 key
openssl rand -hex 16 > /tmp/ex02.key && chmod 0600 /tmp/ex02.key

# Terminal 1 (any OS unprivileged OR swap for `sudo ./bin/syn4ps3 v2-serve --iface eth0 ...` on Linux):
./bin/syn4ps3 v2-serve-udp \
  --listen 127.0.0.1:19998 \
  --model0 testdata/v2_weights_0.json \
  --policy-mask 0x06 \
  --auth-key-file /tmp/ex02.key

# Terminal 2:
go run ./examples/02-adaptive-controller \
  --addr 127.0.0.1:19998 \
  --auth-key-file /tmp/ex02.key
```
