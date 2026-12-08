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
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// Worker executes XDP-decoded binary swarm intents inside a strict filesystem sandbox
// and returns compact 256-byte binary SwarmResult frames directly over UDP.
type Worker struct {
	nodeID  string
	rootDir string
	runner  *synbpf.V2Runner
	k0, k1  uint64

	mu sync.RWMutex
	kv map[string][]byte
}

func NewWorker(nodeID, rootDir string, runner *synbpf.V2Runner, k0, k1 uint64) (*Worker, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve sandbox root: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o755); err != nil {
		return nil, fmt.Errorf("create sandbox root %s: %w", absRoot, err)
	}
	return &Worker{
		nodeID:  nodeID,
		rootDir: filepath.Clean(absRoot),
		runner:  runner,
		k0:      k0,
		k1:      k1,
		kv:      make(map[string][]byte),
	}, nil
}

// Run consumes v2_swarm_rb dispatch events until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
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
		if ev.Subop == wire.SwarmSubopPluginLoad {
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
			var p0, p1 uint32
			if len(val) >= 4 {
				p0 = binary.BigEndian.Uint32(val[0:4])
			}
			if len(val) >= 8 {
				p1 = binary.BigEndian.Uint32(val[4:8])
			}
			if err := w.runner.LoadPlugin(uint32(slotN), parts[1], p0, p1); err != nil {
				res.Status = wire.SwarmStatusIO
				copyData(&res, []byte(err.Error()))
				return res
			}
			ack := fmt.Sprintf("loaded:%d:%s", slotN, parts[1])
			copyData(&res, []byte(ack))
			res.StateVec = hashToLatent([]byte(ack))
			return res
		}
		if ev.Subop == wire.SwarmSubopPluginUnload {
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
		if err != nil || len(key) == 0 {
			res.Status = wire.SwarmStatusInvalid
			return res
		}
		kStr := string(key)
		if ev.Subop == 1 { // PUT
			w.mu.Lock()
			w.kv[kStr] = append([]byte(nil), val...)
			w.mu.Unlock()
			sum := sha256.Sum256(val)
			copyData(&res, sum[:])
			res.StateVec = bytesToLatent(sum[:], int64(len(val)), 7)
		} else { // GET
			w.mu.RLock()
			v, ok := w.kv[kStr]
			w.mu.RUnlock()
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
		out[i] = clamp(int64(hash[i%len(hash)]) - 128)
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
