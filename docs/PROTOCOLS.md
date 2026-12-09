# syn4ps3 Wire & Ring-Buffer Protocols

`syn4ps3` uses compact, fixed-endian, zero-JSON binary wire protocols across all four network and kernel-userspace channels: `"SYN4"` (v1 XDP), `"SYN5"` (v2 XDP), `"SWR1"` (signed actuator results), and `"SYNK"` (peer replication, locking, and chunked blob transfer).

---

## 1. v1 Wire Protocol (`"SYN4"`, UDP `:9999`, 29 Bytes)

Defined in [bpf/nn_core.h](../bpf/nn_core.h) and [internal/wire/frame.go](../internal/wire/frame.go). All multi-byte integers are big-endian.

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| `0` | 4 B | `magic` | `0x53594E34` (`"SYN4"`) |
| `4` | 4 B | `seq` | Monotonic request sequence number (RFC 1982 wraparound) |
| `8` | 4 B | `ack` | Echoed `seq` on responses (`0` on requests) |
| `12` | 1 B | `flags` | `0x01` `FlagReq`, `0x02` `FlagResp`, `0x04` `FlagStage2`, `0x08` `FlagStage2Resp` |
| `13` | 16 B | `payload` | Request: `int8[16]` input features; Response: `payload[0..3]` = `int8[4]` logits |

**Hybrid Deduplication Semantics (`dedup_map` keyed by `(src_ip, src_port)`)**:
- `seq == last_seq`: replays cached `last_out[0..3]` via `XDP_TX` (handles lost replies without re-running inference).
- `(int32)(seq - last_seq) < 0`: drops stale/reordered packet (`XDP_DROP`).
- `(int32)(seq - last_seq) > 0`: runs 2-layer MLP, updates cache, replies via `XDP_TX`.

---

## 2. v2 Multi-Opcode Wire Protocol (`"SYN5"`, UDP `:9998`, 272 Bytes)

Defined in [bpf/v2_core.h](../bpf/v2_core.h), [internal/wire/v2.go](../internal/wire/v2.go), [internal/wire/swarm.go](../internal/wire/swarm.go), and [internal/wire/siphash.go](../internal/wire/siphash.go).

### Frame Header (16 Bytes) + Body (256 Bytes)

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| `0` | 4 B | `magic` | `0x53594E35` (`"SYN5"`) |
| `4` | 1 B | `version` | `2` |
| `5` | 1 B | `opcode` | Command opcode (`0x01..0x0C`); bit `0x80` set on XDP responses |
| `6` | 1 B | `model_id` | Target model slot (`0..7`) |
| `7` | 1 B | `batch_len` | Batch count (`1..4`), plugin slot (`0..7`), peer slot (`0..7`), or swarm `subop` |
| `8` | 4 B | `seq` | Request sequence (big-endian) |
| `12` | 4 B | `ack` | Echoed `seq` on XDP replies |
| `16` | 256 B | `body` | Opcode-specific binary payload |

### Opcode Table

| Opcode | Name | Auth | Purpose |
| :---: | --- | :---: | --- |
| `0x01` | `V2_OP_INFER` | None | Single 64-D `int8` inference (`body[0..63]` -> 16B result in `body[0..15]`) |
| `0x02` | `V2_OP_BATCH_INFER` | None | 1–4 × 64-D vectors in `body[0..255]` (up to 10,752 MACs/pkt) -> 1–4 × 16B results |
| `0x03` | `V2_OP_POLICY_ENFORCE` | None | Runs inference; `XDP_DROP` if `policy_mask & (1 << pred_class)`, else `XDP_TX` |
| `0x04` | `V2_OP_FLOW_INFER` | None | Classifies live tracked flow for `body[0..3]` IPv4 (or sender IP) + returns 28B flow summary in `body[16..43]` |
| `0x05` | `V2_OP_PING` | None | Immediate `XDP_TX` returning `ktime_ns`, `active_slot`, `max_models`, `inline_enforce`, `eval_stride`, `conf_threshold` |
| `0x06` | `V2_OP_STATS` | None | Immediate `XDP_TX` returning 9 × `u64` per-CPU counters in `body[0..71]` |
| `0x07` | `V2_OP_WEIGHT_DELTA` | 256B SipHash | Atomic copy-on-write online update to `w3[neuron][0..15]` (`body[13..28]`) and `b3[neuron]` (`body[29..32]`), flips `active_slot` |
| `0x08` | `V2_OP_POLICY_SET` | 256B SipHash | Updates `policy_mask`, `inline_enforce`, `eval_stride` (1..64), `conf_threshold`, and `inline_model_id` live |
| `0x09` | `V2_OP_FLOW_RESET` | 256B SipHash | Deletes `body[12..15]` IPv4 (or sender IP) from `v2_flow_map` to unblock a dropped flow |
| `0x0A` | `V2_OP_SWARM_INTENT` | 256B SipHash + 32B reply MAC | Classifies 64-D `int8` latent vector (`body[16..79]`), confidence-gates, emits up to 176B operand (`body[80..255]`) to `v2_swarm_rb`, returns signed `XDP_TX` ACK |
| `0x0B` | `V2_OP_PLUGIN_EXEC` | 256B SipHash + 32B reply MAC | Tail-calls `v2_plugins[batch_len & 7]` with payload length `body[12..13]` and bytes `body[80..255]`; empty slot returns `0xFE` with signed MAC |
| `0x0C` | `V2_OP_SWARM_FORWARD` | 256B SipHash + 32B reply MAC | Runs Node 1 MLP, packs 64-D neural tensor + coord IPv4:port (`body[77..82]`, marker `0x55`), forwards via `bpf_fib_lookup` (or `v2_fwd_rb` fallback) to Node 2 `OP_INFER` |
| `0x7F` | `V2_OP_INLINE_AUTO` | Internal | Kernel-internal sentinel for autonomous background flow classification |

### Cryptographic MAC Constructions (Domain-Separated SipHash-2-4, 128-bit Key `k0, k1`)
- **Full-Frame 256B Control Request MAC (`body[0..7]`, domain `V2_DOMAIN_CTRL = 0x01`)**:
  - Input = `seq_be(4B) || opcode(1B) || model_id(1B) || batch_len(1B) || 0x01(1B) || body[8..255](248B)` (256 bytes, computed in XDP via `bpf_loop`).
  - Anti-replay sequence sits in `body[8..11]` (`u32 BE`), validated against a `bpf_spin_lock`-protected 64-entry sliding window in `v2_runtime_map[0]`.
- **Full-Frame XDP_TX Reply MAC (`body[24..31]`, domain `V2_DOMAIN_REPLY = 0x02`)**:
  - Covers `ack_be(4B) || (opcode|0x80)(1B) || model_id(1B) || batch_len(1B) || 0x02(1B) || body[0..23](24B) || magic_be(4B) || 0x00000000(4B) || body[32..255](224B)`.
  - Verified in constant time (`EqualMAC64`) by `wire.VerifyV2ReplyMAC32` on `OP_SWARM_INTENT`, `OP_PLUGIN_EXEC`, `OP_SWARM_FORWARD`, and control-op replies.
- **Hop-1 -> Hop-2 Forwarded Frame MAC (`body[84..91]`, domain `V2_DOMAIN_FWD = 0x03`)**:
  - Hop 1 scrubs unused `body[92..255]` and signs `seq_be || opcode || model_id || batch_len || 0x03 || body[0..83]`. Hop 2 verifies this MAC before executing inference or sending a reply.

### Inference Result Slot Layout (16 Bytes per Batch Item)
`body[i*16 .. i*16+15]`: `[logits[0..7] (8B int8), pred_class (1B), confidence (1B, 0..255), active_slot (1B), model_id (1B), flags (4B)]`.
- On `OP_SWARM_INTENT` ACK: `body[12]=dispatched`, `body[13]=rejected_low_conf`, `body[14]=conf_threshold`, `body[24..31]=reply_mac`.
- On `OP_SWARM_FORWARD` triangular reply (from Node 2): `body[12]=1`, `body[16..20]=(hop1_pred, hop1_conf, hop1_slot, hop1_model, peer_slot)`, `body[21]=1 (hopped)`, `body[22]=(1=FIB fast path, 2=cold-ARP fallback)`, `body[24..31]=reply_mac`.

---

## 3. Binary Swarm Operands & Signed `SwarmResult` (`"SWR1"`, 264 Bytes)

Defined in [internal/wire/swarm.go](../internal/wire/swarm.go) and [internal/nn/swarm.go](../internal/nn/swarm.go).

### Binary TLV Operand (max 176 Bytes)
`[key_len (1B, <=120), key_bytes..., val_len (1B), val_bytes...]` (`2 + key_len + val_len <= 176`).

### 8 Neural-Router Action Classes (`model_id=0`, `testdata/v2_swarm_model.json`)

| Class | Name | Subops (`batch_len`) |
| :---: | --- | --- |
| `0` | `noop_heartbeat` | Returns `nodeID` |
| `1` | `fs_stat` | Sandboxed `stat` + 28-byte SHA-256 prefix |
| `2` | `fs_write` | Atomic temp-file + rename write inside sandbox; returns size + SHA-256 |
| `3` | `fs_read` | Sandboxed file read (up to 176B in frame) |
| `4` | `fs_list` | Sorted directory listing inside sandbox |
| `5` | `sys_metrics` | Quantized `/proc/loadavg`, `/proc/meminfo`, `/proc/uptime`, sandbox file count -> 64-D `StateVec` + 20B binary summary |
| `6` | `net_policy` | `0`=XDP stats, `2`=plugin load, `3`=plugin unload, `4`=plugin telemetry, `5`=adapt config/apply, `6`=multi-KB blob/model sync |
| `7` | `kv_state` | `0`=KV get, `1`=KV put (replicated), `2`=KV del (tombstone), `3`=lock acquire, `4`=lock release, `5`=lock status, `6`=KV mesh digest & GC stats |

### Signed `SwarmResult` Frame (264 Bytes, UDP Return Path)

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| `0` | 4 B | `magic` | `0x53575231` (`"SWR1"`) |
| `4` | 4 B | `task_seq` | Echoed monotonic `task_seq` |
| `8` | 1 B | `action` | Decoded XDP action class (`0..7`) |
| `9` | 1 B | `status` | `0`=OK, `1`=SandboxBlocked, `2`=NotFound, `3`=IOError, `4`=Invalid, `5`=Busy (lock contention) |
| `10` | 1 B | `confidence` | Softmax confidence (`0..255`) from XDP |
| `11` | 1 B | `data_len` | Valid bytes in `data[0..data_len]` (`<=176`) |
| `12` | 4 B | `exec_us` | Actuator execution duration in microseconds |
| `16` | 64 B | `state_vec` | Quantized `int8[64]` latent output embedding for zero-text model-to-model relay |
| `80` | 176 B | `data` | Binary result payload |
| `256` | 8 B | `mac` | SipHash-2-4 MAC over bytes `[0..255]` |

---

## 4. Peer-to-Peer Binary Mesh Protocol (`"SYNK"`, UDP `:9997`)

Defined in [internal/wire/kv_sync.go](../internal/wire/kv_sync.go) and [internal/swarm/kv_mesh.go](../internal/swarm/kv_mesh.go).

### Frame Layout (48B Header + Key + Val + 8B SipHash-2-4 MAC)

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| `0` | 4 B | `magic` | `0x53594E4B` (`"SYNK"`) |
| `4` | 1 B | `version` | `1` |
| `5` | 1 B | `op` | `1..11` (see below) |
| `6` | 1 B | `key_len` | `<= 64` |
| `7` | 1 B | `val_len` | `<= 176` |
| `8` | 4 B | `msg_id` | Request/vote correlation ID |
| `12` | 4 B | `ttl_ms` | Lease TTL or remaining TTL (ms) |
| `16` | 8 B | `lamport_ts` | Lamport logical timestamp |
| `24` | 8 B | `token` | Monotonic fencing token, 64-bit root digest, 16-bit `diffMask`, `gcWatermark`, or SHA-256 prefix |
| `32` | 16 B | `origin_id` | NUL-padded ASCII sender node identifier |
| `48` | `K+V` B | `key || val` | Binary key and value/payload |
| `end-8` | 8 B | `mac` | SipHash-2-4 MAC over all preceding bytes `[0..48+K+V)` |

### `"SYNK"` Opcodes

| Op | Name | Semantics |
| :---: | --- | --- |
| `1` | `KVSyncOpPut` | LWW replicated write (fenced if `lamport_ts <= gcWatermark`) |
| `2` | `KVSyncOpDel` | LWW replicated tombstone delete (fenced if `lamport_ts <= gcWatermark`) |
| `3` | `KVSyncOpLockReq` | Distributed quorum lease proposal (`key=lockName`, `token`, `ttl_ms`) |
| `4` | `KVSyncOpLockGrant` | Peer vote granting lease |
| `5` | `KVSyncOpLockDeny` | Peer vote denying lease (returns active `holder`, `token`, remaining `ttl_ms`) |
| `6` | `KVSyncOpLockRelease` | Replicated lease release (checked against holder and fencing token) |
| `7` | `KVSyncOpDigest` | 100 ms gossip: `token=rootDigest`, `val[0..63]=16×u32` bucket digests, `val[64..71]=gcWatermark` |
| `8` | `KVSyncOpSyncReq` | Pull request: `token=16-bit diffMask`; `val[0]=1` requests authoritative live snapshot replace |
| `9` | `KVSyncOpBlobChunk` | Chunked transfer: `val=[kind(1B), modelID(1B), chunkIdx(2B), totalChunks(2B), sha256_8B(8B), data(<=162B)]` |
| `10` | `KVSyncOpBlobAck` | SHA-256 verified blob completion ACK (`token=sha256_8B`) |
| `11` | `KVSyncOpFullSnapshot` | Authoritative live entry sent during GC-watermark snapshot replacement (bypasses `<= gcWatermark` fence) |

---

## 5. Kernel-to-Userspace Ring Buffers

| Ring Buffer | Record Size | Producer | Consumer |
| --- | ---: | --- | --- |
| `events_rb` (v1, 256 KiB) | 32 B (`struct syn_event`) | `xdp_nn.c` | `syn4ps3 watch` |
| `v2_events_rb` (v2, 256 KiB) | 32 B (`struct v2_event`) | `xdp_v2.c` | `syn4ps3 v2-watch`, `syn4ps3 v2-adapt` |
| `v2_swarm_rb` (v2, 512 KiB) | 216 B (`struct v2_swarm_event`) | `xdp_v2_layer3` | `syn4ps3 swarm-node` (`Worker.Run`) |
| `v2_fwd_rb` (v2, 256 KiB) | 280 B (`struct v2_fwd_fallback`) | `xdp_v2_layer3` (on `NO_NEIGH`) | `syn4ps3 swarm-node` (`Worker.runFwdFallbackLoop`) |
