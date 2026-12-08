package swarm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// Worker executes XDP-decoded binary swarm intents inside a strict filesystem sandbox,
// participates in the SipHash-authenticated binary KV/lock replication mesh ("SYNK"),
// runs optional plugin-driven autonomous model micro-updates, and returns SipHash-signed
// 264-byte binary SwarmResult frames directly over UDP.
type Worker struct {
	nodeID    string
	rootDir   string
	runner    *synbpf.V2Runner
	k0, k1    uint64
	mesh      *KVMesh
	autoAdapt bool

	adaptMu          sync.Mutex
	lastAnomalyTotal uint64
	microUpdates     atomic.Uint32
}

// NewWorker constructs a local-only Worker (single-node KV/lock mesh, no peer sync socket).
func NewWorker(nodeID, rootDir string, runner *synbpf.V2Runner, k0, k1 uint64) (*Worker, error) {
	return NewWorkerWithMesh(nodeID, rootDir, runner, k0, k1, "", nil, false)
}

// NewWorkerWithMesh constructs a Worker wired into a peer-to-peer binary SYNK replication &
// distributed locking mesh with optional background plugin-to-model autonomous adaptation.
func NewWorkerWithMesh(nodeID, rootDir string, runner *synbpf.V2Runner, k0, k1 uint64, syncListen string, peers []PeerSyncEndpoint, autoAdapt bool) (*Worker, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve sandbox root: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o755); err != nil {
		return nil, fmt.Errorf("create sandbox root %s: %w", absRoot, err)
	}
	mesh, err := NewKVMesh(nodeID, syncListen, peers, k0, k1)
	if err != nil {
		return nil, fmt.Errorf("init binary KV/lock mesh: %w", err)
	}
	w := &Worker{
		nodeID:    nodeID,
		rootDir:   filepath.Clean(absRoot),
		runner:    runner,
		k0:        k0,
		k1:        k1,
		mesh:      mesh,
		autoAdapt: autoAdapt,
	}
	mesh.SetBlobHandler(w.handleIncomingBlob)
	return w, nil
}

func (w *Worker) handleIncomingBlob(name string, kind, modelID uint8, data []byte) error {
	switch kind {
	case wire.BlobKindModel:
		if w.runner == nil {
			return fmt.Errorf("no live V2Runner for model blob %q", name)
		}
		nextSlot, err := w.runner.HotSwapModelRaw(modelID, data)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		w.mesh.Put("blob:model:"+w.nodeID, []byte(fmt.Sprintf("model=%d,slot=%d,bytes=%d,sha=%x", modelID, nextSlot, len(data), sum[:4])))
		return nil

	default: // wire.BlobKindFile
		rel := filepath.Join("blobs", filepath.Base(name))
		full, err := w.resolveSandboxed(rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		tmp := full + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, full); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		sum := sha256.Sum256(data)
		w.mesh.Put("blob:file:"+w.nodeID+":"+filepath.Base(name), []byte(fmt.Sprintf("bytes=%d,sha=%x", len(data), sum[:4])))
		return nil
	}
}

// Mesh exposes the worker's binary KV/lock replication mesh for diagnostics or tests.
func (w *Worker) Mesh() *KVMesh {
	return w.mesh
}

// Close shuts down the worker's peer replication mesh.
func (w *Worker) Close() error {
	if w.mesh != nil {
		return w.mesh.Close()
	}
	return nil
}

// Run consumes v2_swarm_rb dispatch events, drains zero-drop cold-ARP fallbacks from v2_fwd_rb,
// and optionally drives background plugin-to-model autonomous micro-updates until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	defer w.Close()
	if w.runner != nil {
		go w.runFwdFallbackLoop(ctx)
	}
	if w.autoAdapt && w.runner != nil {
		go w.runAutoAdaptLoop(ctx)
	}
	return w.runner.WatchSwarmEvents(ctx, func(ev synbpf.SwarmEvent) bool {
		start := time.Now()
		res := w.Execute(ev)
		res.ExecUS = uint32(time.Since(start).Microseconds())
		if ev.ReplyPort != 0 && ev.SrcIP != nil {
			w.sendResult(ev.SrcIP, ev.ReplyPort, res)
		}
		return true
	})
}

// runFwdFallbackLoop drains complete 272B frames handed off by XDP on BPF_FIB_LKUP_RET_NO_NEIGH
// and sends them through a normal Linux UDP socket—forcing kernel ARP resolution with zero drops.
func (w *Worker) runFwdFallbackLoop(ctx context.Context) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return
	}
	defer sock.Close()

	_ = w.runner.WatchFwdFallbacks(ctx, func(ev synbpf.FwdFallbackEvent) bool {
		if ev.DstIP != nil && ev.DstPort != 0 && len(ev.Frame) == wire.V2FrameSize {
			_, _ = sock.WriteToUDP(ev.Frame, &net.UDPAddr{IP: ev.DstIP, Port: int(ev.DstPort)})
		}
		return true
	})
}

func (w *Worker) runAutoAdaptLoop(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			slots, _, err := w.runner.PluginTelemetry(0)
			if err != nil {
				continue
			}
			var totalAnom uint64
			for _, s := range slots {
				totalAnom += uint64(s.AnomalyHits)
			}
			w.adaptMu.Lock()
			needsAdapt := totalAnom > w.lastAnomalyTotal
			if needsAdapt {
				w.lastAnomalyTotal = totalAnom
			}
			w.adaptMu.Unlock()
			if needsAdapt {
				_, _, _, _ = w.applyCoordinatedMicroUpdate(ctx, nn.SwarmActNetPolicy, 8, 8)
			}
		}
	}
}

// applyCoordinatedMicroUpdate coordinates via distributed quorum lock "adapt-model-0",
// applies an atomic double-buffered online micro-update to model_id=0, replicates the
// adaptation record into the binary KV mesh, and releases the lock.
func (w *Worker) applyCoordinatedMicroUpdate(ctx context.Context, targetClass uint8, biasDelta int32, confStep uint8) (nextSlot uint32, newConf uint8, fencingToken uint64, err error) {
	if w.runner == nil {
		return 0, 0, 0, fmt.Errorf("no live V2Runner attached")
	}
	dec := w.mesh.AcquireLock(ctx, "adapt-model-0", 2*time.Second)
	if !dec.Acquired {
		return 0, 0, dec.Token, fmt.Errorf("distributed lock adapt-model-0 busy (holder=%s token=%d)", dec.Holder, dec.Token)
	}
	defer w.mesh.ReleaseLock("adapt-model-0", dec.Token)

	_, st, err := w.runner.PluginTelemetry(0)
	if err != nil {
		return 0, 0, dec.Token, err
	}
	targetConf := int(st.ConfThreshold) + int(confStep)
	if targetConf > 220 {
		targetConf = 220
	}
	if targetConf < 1 {
		targetConf = int(st.ConfThreshold)
	}

	var w3Delta [nn.V2H2Dim]int8
	if biasDelta > 0 {
		w3Delta[0] = 1
	} else if biasDelta < 0 {
		w3Delta[0] = -1
	}
	nextSlot, newConf, err = w.runner.ApplyMicroUpdate(0, targetClass&(wire.V2OutDim-1), w3Delta, biasDelta, uint8(targetConf))
	if err != nil {
		return 0, 0, dec.Token, err
	}
	cnt := w.microUpdates.Add(1)

	// Replicate compact adaptation audit state across the binary KV mesh
	audit := fmt.Sprintf("slot=%d,conf=%d,updates=%d,token=%d", nextSlot, newConf, cnt, dec.Token)
	w.mesh.Put("adapt:last:"+w.nodeID, []byte(audit))
	return nextSlot, newConf, dec.Token, nil
}

func (w *Worker) sendResult(dstIP net.IP, replyPort uint16, res wire.SwarmResult) {
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: dstIP, Port: int(replyPort)})
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write(res.MarshalSigned(w.k0, w.k1))
}

// Execute runs the binary action class decoded by the XDP neural router.
func (w *Worker) Execute(ev synbpf.SwarmEvent) wire.SwarmResult {
	res := wire.SwarmResult{
		TaskSeq:    ev.TaskSeq,
		Action:     ev.PredClass,
		Status:     wire.SwarmStatusOK,
		Confidence: ev.Confidence,
	}

	switch ev.PredClass {
	case nn.SwarmActNoop:
		payload := []byte(w.nodeID)
		copyData(&res, payload)
		res.StateVec = hashToLatent(payload)

	case nn.SwarmActFSStat:
		rel, _, err := wire.DecodeBinaryOperand(ev.Operand)
		if err != nil || len(rel) == 0 {
			res.Status = wire.SwarmStatusInvalid
			return res
		}
		full, err := w.resolveSandboxed(string(rel))
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		fi, err := os.Stat(full)
		if err != nil {
			if os.IsNotExist(err) {
				res.Status = wire.SwarmStatusNotFound
			} else {
				res.Status = wire.SwarmStatusIO
			}
			return res
		}
		content, _ := os.ReadFile(full)
		sum := sha256.Sum256(content)
		var meta [48]byte
		binary.BigEndian.PutUint64(meta[0:8], uint64(fi.Size()))
		binary.BigEndian.PutUint32(meta[8:12], uint32(fi.Mode()))
		binary.BigEndian.PutUint64(meta[12:20], uint64(fi.ModTime().Unix()))
		copy(meta[20:48], sum[:28])
		copyData(&res, meta[:])
		res.StateVec = bytesToLatent(sum[:], fi.Size(), int64(fi.Mode()))

	case nn.SwarmActFSWrite:
		rel, data, err := wire.DecodeBinaryOperand(ev.Operand)
		if err != nil || len(rel) == 0 {
			res.Status = wire.SwarmStatusInvalid
			return res
		}
		full, err := w.resolveSandboxed(string(rel))
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			res.Status = wire.SwarmStatusIO
			return res
		}
		tmp := full + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			res.Status = wire.SwarmStatusIO
			return res
		}
		if err := os.Rename(tmp, full); err != nil {
			_ = os.Remove(tmp)
			res.Status = wire.SwarmStatusIO
			return res
		}
		sum := sha256.Sum256(data)
		var ack [40]byte
		binary.BigEndian.PutUint64(ack[0:8], uint64(len(data)))
		copy(ack[8:40], sum[:])
		copyData(&res, ack[:])
		res.StateVec = bytesToLatent(sum[:], int64(len(data)), 1)

	case nn.SwarmActFSRead:
		rel, _, err := wire.DecodeBinaryOperand(ev.Operand)
		if err != nil || len(rel) == 0 {
			res.Status = wire.SwarmStatusInvalid
			return res
		}
		full, err := w.resolveSandboxed(string(rel))
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		data, err := os.ReadFile(full)
		if err != nil {
			if os.IsNotExist(err) {
				res.Status = wire.SwarmStatusNotFound
			} else {
				res.Status = wire.SwarmStatusIO
			}
			return res
		}
		copyData(&res, data)
		sum := sha256.Sum256(data)
		res.StateVec = bytesToLatent(sum[:], int64(len(data)), 2)

	case nn.SwarmActFSList:
		rel, _, err := wire.DecodeBinaryOperand(ev.Operand)
		if err != nil {
			res.Status = wire.SwarmStatusInvalid
			return res
		}
		sub := "."
		if len(rel) > 0 {
			sub = string(rel)
		}
		full, err := w.resolveSandboxed(sub)
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		entries, err := os.ReadDir(full)
		if err != nil {
			res.Status = wire.SwarmStatusIO
			return res
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		joined := []byte(strings.Join(names, "\n"))
		copyData(&res, joined)
		sum := sha256.Sum256(joined)
		res.StateVec = bytesToLatent(sum[:], int64(len(names)), 3)

	case nn.SwarmActSysMetrics:
		vec, summary := collectKernelMetricsVector(w.rootDir)
		res.StateVec = vec
		copyData(&res, summary)

	case nn.SwarmActNetPolicy:
		if w.runner == nil {
			res.Status = wire.SwarmStatusIO
			return res
		}
		switch ev.Subop {
		case wire.SwarmSubopPluginLoad:
			key, val, err := wire.DecodeBinaryOperand(ev.Operand)
			if err != nil || len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			// key format: "<slot>:<module_name>" (e.g. "0:mod_entropy_probe")
			parts := strings.SplitN(string(key), ":", 2)
			if len(parts) != 2 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			slotN, err := strconv.ParseUint(parts[0], 10, 32)
			if err != nil || slotN >= wire.V2MaxPlugins {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			var p0, p1, adaptThresh, adaptStep, p2 uint32
			if len(val) >= 4 {
				p0 = binary.BigEndian.Uint32(val[0:4])
			}
			if len(val) >= 8 {
				p1 = binary.BigEndian.Uint32(val[4:8])
			}
			if len(val) >= 12 {
				adaptThresh = binary.BigEndian.Uint32(val[8:12])
			}
			if len(val) >= 16 {
				adaptStep = binary.BigEndian.Uint32(val[12:16])
			}
			if len(val) >= 20 {
				p2 = binary.BigEndian.Uint32(val[16:20])
			}
			if err := w.runner.LoadPluginWithAdapt(uint32(slotN), parts[1], p0, p1, adaptThresh, adaptStep, p2); err != nil {
				res.Status = wire.SwarmStatusIO
				copyData(&res, []byte(err.Error()))
				return res
			}
			ack := fmt.Sprintf("loaded:%d:%s:adapt=%d/%d", slotN, parts[1], adaptThresh, adaptStep)
			copyData(&res, []byte(ack))
			res.StateVec = hashToLatent([]byte(ack))
			return res

		case wire.SwarmSubopPluginUnload:
			key, _, err := wire.DecodeBinaryOperand(ev.Operand)
			if err != nil || len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			slotN, err := strconv.ParseUint(string(key), 10, 32)
			if err != nil || slotN >= wire.V2MaxPlugins {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			if err := w.runner.UnloadPlugin(uint32(slotN)); err != nil {
				res.Status = wire.SwarmStatusIO
				copyData(&res, []byte(err.Error()))
				return res
			}
			ack := fmt.Sprintf("unloaded:%d", slotN)
			copyData(&res, []byte(ack))
			res.StateVec = hashToLatent([]byte(ack))
			return res

		case wire.SwarmSubopPluginTelemetry:
			slots, st, err := w.runner.PluginTelemetry(0)
			if err != nil {
				res.Status = wire.SwarmStatusIO
				copyData(&res, []byte(err.Error()))
				return res
			}
			// Pack header (12B) + up to 8 x 20B = 172B (fits in 176B SwarmResult.Data!)
			// Header: [active_slot(1), conf_threshold(1), inline_en(1), active_count(1), update_seq(4), micro_updates(4)]
			// Per slot (20B): [slot(1), active(1), ewma(1), last(1), hits(4), anomaly_hits(4), adapt_thresh(4), adapt_events(4)]
			var buf [12 + wire.V2MaxPlugins*20]byte
			var activeCnt uint8
			for _, s := range slots {
				if s.Active {
					activeCnt++
				}
			}
			buf[0] = uint8(st.ActiveSlot)
			buf[1] = st.ConfThreshold
			if st.InlineEnforce {
				buf[2] = 1
			}
			buf[3] = activeCnt
			binary.BigEndian.PutUint32(buf[4:8], st.UpdateSeq)
			binary.BigEndian.PutUint32(buf[8:12], w.microUpdates.Load())
			for i, s := range slots {
				off := 12 + i*20
				buf[off+0] = s.Slot
				if s.Active {
					buf[off+1] = 1
				}
				buf[off+2] = uint8(s.EWMAScore)
				buf[off+3] = uint8(s.LastScore)
				binary.BigEndian.PutUint32(buf[off+4:off+8], s.Hits)
				binary.BigEndian.PutUint32(buf[off+8:off+12], s.AnomalyHits)
				binary.BigEndian.PutUint32(buf[off+12:off+16], s.AdaptThresh)
				binary.BigEndian.PutUint32(buf[off+16:off+20], s.AdaptEvents)
			}
			copyData(&res, buf[:])
			res.StateVec = hashToLatent(buf[:])
			return res

		case wire.SwarmSubopAdaptTrigger:
			key, val, err := wire.DecodeBinaryOperand(ev.Operand)
			if err != nil {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			mode := string(key)
			if mode == "config" {
				if len(val) < 12 {
					res.Status = wire.SwarmStatusInvalid
					return res
				}
				slot := binary.BigEndian.Uint32(val[0:4])
				thresh := binary.BigEndian.Uint32(val[4:8])
				step := binary.BigEndian.Uint32(val[8:12])
				if err := w.runner.ConfigurePluginAdapt(slot, thresh, step); err != nil {
					res.Status = wire.SwarmStatusIO
					copyData(&res, []byte(err.Error()))
					return res
				}
				ack := fmt.Sprintf("adapt_cfg:slot=%d:thresh=%d:step=%d", slot, thresh, step)
				copyData(&res, []byte(ack))
				res.StateVec = hashToLatent([]byte(ack))
				return res
			}
			// mode == "apply": closed-loop lock-coordinated micro-update
			targetClass := uint8(nn.SwarmActNetPolicy)
			biasDelta := int32(8)
			confStep := uint8(12)
			if len(val) >= 6 {
				targetClass = val[0]
				confStep = val[1]
				biasDelta = int32(binary.BigEndian.Uint32(val[2:6]))
			}
			nextSlot, newConf, token, err := w.applyCoordinatedMicroUpdate(context.Background(), targetClass, biasDelta, confStep)
			if err != nil {
				res.Status = wire.SwarmStatusBusy
				copyData(&res, []byte(err.Error()))
				return res
			}
			// Binary reply: [next_slot(1), new_conf(1), target_class(1), 0, micro_updates(4), fencing_token(8)]
			var out [16]byte
			out[0] = uint8(nextSlot)
			out[1] = newConf
			out[2] = targetClass
			binary.BigEndian.PutUint32(out[4:8], w.microUpdates.Load())
			binary.BigEndian.PutUint64(out[8:16], token)
			copyData(&res, out[:])
			res.StateVec = bytesToLatent(out[:], int64(newConf), int64(nextSlot))
			return res

		case wire.SwarmSubopBlobSync:
			key, val, err := wire.DecodeBinaryOperand(ev.Operand)
			if err != nil || len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			kStr := string(key)
			var blobKind uint8
			var modelID uint8
			var blobName string
			var payload []byte
			if kStr == "model" {
				blobKind = wire.BlobKindModel
				if len(val) >= 1 {
					modelID = val[0] & (wire.V2MaxModels - 1)
				}
				blobName = fmt.Sprintf("model-%d.bin", modelID)
				payload, err = w.runner.ExportModelRaw(modelID)
				if err != nil {
					res.Status = wire.SwarmStatusIO
					copyData(&res, []byte(err.Error()))
					return res
				}
			} else if strings.HasPrefix(kStr, "file:") {
				rel := strings.TrimPrefix(kStr, "file:")
				full, rerr := w.resolveSandboxed(rel)
				if rerr != nil {
					res.Status = wire.SwarmStatusSandbox
					return res
				}
				payload, err = os.ReadFile(full)
				if err != nil {
					res.Status = wire.SwarmStatusNotFound
					return res
				}
				blobKind = wire.BlobKindFile
				blobName = filepath.Base(rel)
			} else {
				res.Status = wire.SwarmStatusInvalid
				return res
			}

			acked, hashHex, chunks, serr := w.mesh.SendBlob(context.Background(), blobName, blobKind, modelID, payload)
			if serr != nil {
				res.Status = wire.SwarmStatusIO
				copyData(&res, []byte(serr.Error()))
				return res
			}
			ack := fmt.Sprintf("blob_synced:name=%s,kind=%d,bytes=%d,chunks=%d,acked=%d,sha=%s",
				blobName, blobKind, len(payload), chunks, acked, hashHex)
			copyData(&res, []byte(ack))
			res.StateVec = hashToLatent([]byte(ack))
			return res
		}

		if st, err := w.runner.Stats(); err == nil {
			var buf [40]byte
			binary.BigEndian.PutUint64(buf[0:8], st.RxValid)
			binary.BigEndian.PutUint64(buf[8:16], st.TxOK)
			binary.BigEndian.PutUint64(buf[16:24], st.InlineDrop)
			binary.BigEndian.PutUint64(buf[24:32], st.SwarmDispatch)
			binary.BigEndian.PutUint64(buf[32:40], st.TailCalls)
			copyData(&res, buf[:])
			res.StateVec = hashToLatent(buf[:])
			return res
		}
		res.Status = wire.SwarmStatusIO

	case nn.SwarmActKVState:
		key, val, err := wire.DecodeBinaryOperand(ev.Operand)
		if err != nil {
			res.Status = wire.SwarmStatusInvalid
			return res
		}
		kStr := string(key)

		switch ev.Subop {
		case wire.SwarmSubopKVPut:
			if len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			ts := w.mesh.Put(kStr, val)
			sum := sha256.Sum256(val)
			var ack [40]byte
			binary.BigEndian.PutUint64(ack[0:8], ts)
			copy(ack[8:40], sum[:])
			copyData(&res, ack[:])
			res.StateVec = bytesToLatent(sum[:], int64(len(val)), int64(ts))

		case wire.SwarmSubopKVDel:
			if len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			ts := w.mesh.Delete(kStr)
			var ack [8]byte
			binary.BigEndian.PutUint64(ack[0:8], ts)
			copyData(&res, ack[:])
			res.StateVec = hashToLatent(ack[:])

		case wire.SwarmSubopLockAcquire:
			if len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			ttlMS := uint32(5000)
			if len(val) >= 4 {
				if v := binary.BigEndian.Uint32(val[0:4]); v > 0 {
					ttlMS = v
				}
			}
			dec := w.mesh.AcquireLock(context.Background(), kStr, time.Duration(ttlMS)*time.Millisecond)
			if !dec.Acquired {
				res.Status = wire.SwarmStatusBusy
			}
			copyData(&res, encodeLockDecision(dec))
			res.StateVec = bytesToLatent([]byte(dec.Holder), int64(dec.Token), int64(dec.RemainingMS))

		case wire.SwarmSubopLockRelease:
			if len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			var tok uint64
			if len(val) >= 8 {
				tok = binary.BigEndian.Uint64(val[0:8])
			}
			ok, dec := w.mesh.ReleaseLock(kStr, tok)
			if !ok {
				res.Status = wire.SwarmStatusBusy
			}
			copyData(&res, encodeLockDecision(dec))
			res.StateVec = hashToLatent([]byte(kStr))

		case wire.SwarmSubopLockStatus:
			if len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			dec := w.mesh.LockStatus(kStr)
			copyData(&res, encodeLockDecision(dec))
			res.StateVec = hashToLatent([]byte(dec.Holder))

		case wire.SwarmSubopKVDigest:
			st := w.mesh.Stats()
			var buf [88]byte
			binary.BigEndian.PutUint32(buf[0:4], st.LiveKeys)
			binary.BigEndian.PutUint32(buf[4:8], st.ActiveLocks)
			binary.BigEndian.PutUint64(buf[8:16], st.LamportTS)
			binary.BigEndian.PutUint64(buf[16:24], st.StateDigest)
			binary.BigEndian.PutUint64(buf[24:32], st.SyncSent)
			binary.BigEndian.PutUint64(buf[32:40], st.SyncApplied)
			binary.BigEndian.PutUint64(buf[40:48], st.AuthRejected)
			binary.BigEndian.PutUint32(buf[48:52], st.PeerCount)
			binary.BigEndian.PutUint64(buf[52:60], st.AntiEntropyRepairs)
			binary.BigEndian.PutUint64(buf[60:68], st.BlobsReceived)
			binary.BigEndian.PutUint64(buf[68:76], st.KeysRepaired)
			binary.BigEndian.PutUint32(buf[76:80], st.AssembliesTracked)
			binary.BigEndian.PutUint64(buf[80:88], st.EvictedEntries)
			copyData(&res, buf[:])
			res.StateVec = hashToLatent(buf[:])

		default: // SwarmSubopKVGet (0)
			if len(key) == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			v, _, _, ok := w.mesh.Get(kStr)
			if !ok {
				res.Status = wire.SwarmStatusNotFound
				return res
			}
			copyData(&res, v)
			sum := sha256.Sum256(v)
			res.StateVec = bytesToLatent(sum[:], int64(len(v)), 7)
		}

	default:
		res.Status = wire.SwarmStatusInvalid
	}

	return res
}

func encodeLockDecision(d LockDecision) []byte {
	// [flags(1: bit0=acquired, bit1=held), holderLen(1), remMS(4), token(8), holder...]
	h := []byte(d.Holder)
	if len(h) > 64 {
		h = h[:64]
	}
	out := make([]byte, 14+len(h))
	var flags byte
	if d.Acquired {
		flags |= 1
	}
	if d.Held {
		flags |= 2
	}
	out[0] = flags
	out[1] = byte(len(h))
	binary.BigEndian.PutUint32(out[2:6], d.RemainingMS)
	binary.BigEndian.PutUint64(out[6:14], d.Token)
	copy(out[14:], h)
	return out
}

func decodeLockDecision(lockName string, raw []byte) LockDecision {
	d := LockDecision{LockName: lockName}
	if len(raw) < 14 {
		return d
	}
	d.Acquired = (raw[0] & 1) != 0
	d.Held = (raw[0] & 2) != 0
	hLen := int(raw[1])
	d.RemainingMS = binary.BigEndian.Uint32(raw[2:6])
	d.Token = binary.BigEndian.Uint64(raw[6:14])
	if 14+hLen <= len(raw) {
		d.Holder = string(raw[14 : 14+hLen])
	}
	return d
}

func (w *Worker) resolveSandboxed(relPath string) (string, error) {
	if filepath.IsAbs(relPath) {
		return "", fmt.Errorf("absolute path forbidden in sandbox: %q", relPath)
	}
	joined := filepath.Clean(filepath.Join(w.rootDir, relPath))
	if joined != w.rootDir && !strings.HasPrefix(joined, w.rootDir+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes sandbox: %q", relPath)
	}
	return joined, nil
}

func copyData(res *wire.SwarmResult, src []byte) {
	n := len(src)
	if n > wire.SwarmOperandMax {
		n = wire.SwarmOperandMax
	}
	res.DataLen = uint8(n)
	copy(res.Data[:n], src[:n])
}

func hashToLatent(b []byte) [wire.V2InDim]int8 {
	sum := sha256.Sum256(b)
	var out [wire.V2InDim]int8
	for i := 0; i < wire.V2InDim; i++ {
		out[i] = int8(int(sum[i%len(sum)]) - 128)
	}
	return out
}

func bytesToLatent(hash []byte, metricA, metricB int64) [wire.V2InDim]int8 {
	var out [wire.V2InDim]int8
	clamp := func(v int64) int8 {
		if v < -120 {
			return -120
		}
		if v > 120 {
			return 120
		}
		return int8(v)
	}
	out[0] = clamp(metricA - 60)
	out[1] = clamp(metricB - 60)
	for i := 2; i < wire.V2InDim; i++ {
		if len(hash) == 0 {
			out[i] = 0
		} else {
			out[i] = clamp(int64(hash[i%len(hash)]) - 128)
		}
	}
	return out
}

func collectKernelMetricsVector(sandboxDir string) ([wire.V2InDim]int8, []byte) {
	var load1, memAvailPct, uptimeSec float64
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 1 {
			load1, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var memTotal, memAvail float64
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				memTotal, _ = strconv.ParseFloat(fields[1], 64)
			case "MemAvailable:":
				memAvail, _ = strconv.ParseFloat(fields[1], 64)
			}
		}
		if memTotal > 0 {
			memAvailPct = (memAvail / memTotal) * 100.0
		}
	}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 1 {
			uptimeSec, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	entries, _ := os.ReadDir(sandboxDir)

	clamp := func(v float64) int8 {
		if v < -120 {
			return -120
		}
		if v > 120 {
			return 120
		}
		return int8(v)
	}

	var vec [wire.V2InDim]int8
	loadFeat := clamp(load1*25.0 - 50.0)
	memFeat := clamp(memAvailPct*2.0 - 100.0)
	upFeat := clamp(uptimeSec/1000.0 - 60.0)
	fileFeat := clamp(float64(len(entries))*10.0 - 40.0)

	for i := 0; i < wire.V2InDim; i++ {
		switch i % 4 {
		case 0:
			vec[i] = loadFeat
		case 1:
			vec[i] = memFeat
		case 2:
			vec[i] = upFeat
		default:
			vec[i] = fileFeat
		}
	}

	// Compact binary summary: [load1_milli(u32), mem_avail_pct_x100(u32), uptime_sec(u64), sandbox_files(u32)]
	var summary [20]byte
	binary.BigEndian.PutUint32(summary[0:4], uint32(load1*1000))
	binary.BigEndian.PutUint32(summary[4:8], uint32(memAvailPct*100))
	binary.BigEndian.PutUint64(summary[8:16], uint64(uptimeSec))
	binary.BigEndian.PutUint32(summary[16:20], uint32(len(entries)))
	return vec, summary[:]
}
