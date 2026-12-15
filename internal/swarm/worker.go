package swarm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

const (
	// DefaultMaxSandboxFileBytes bounds single-file reads in FSRead/FSStat/BlobSync (64 KiB).
	DefaultMaxSandboxFileBytes int64 = 64 * 1024
	// DefaultMaxSandboxDiskBytes bounds total bytes stored inside the sandbox root (64 MiB).
	DefaultMaxSandboxDiskBytes int64 = 64 * 1024 * 1024
	// DefaultSysPinDir is the pinned BPF map directory of a live sys tracer used for
	// distributed sys_model hot-swaps when WorkerConfig.SysPinDir is empty.
	DefaultSysPinDir = "/sys/fs/bpf/syn4ps3_sys"
	v2ModelRawSize   = 2928
	sysMaxModels     = 4
)

// SysCanaryStats is the subset of pinned sys-tracer statistics used by the
// sys_model canary watcher (decoupled from internal/bpf).
type SysCanaryStats struct {
	LSMDeny uint64
}

// Worker executes XDP-decoded binary swarm intents inside a kernel-enforced os.Root
// filesystem sandbox, participates in the SipHash-authenticated binary KV/lock
// replication mesh ("SYNK"), runs optional plugin-driven autonomous model micro-updates,
// and returns SipHash-signed 264-byte binary SwarmResult frames directly over UDP.
type Worker struct {
	nodeID                string
	rootDir               string
	root                  *os.Root
	runner                Runner
	keyMu                 sync.RWMutex
	k0, k1                uint64
	mesh                  *KVMesh
	autoAdapt             bool
	allowHostMetric       bool
	maxFileBytes          int64
	maxDiskBytes          int64
	sysPinDir             string
	sysHotSwapFn          func(pinDir string, modelID uint8, model nn.V2Model) (uint32, error)
	sysModelPubKey        ed25519.PublicKey
	sysModelPrivKey       ed25519.PrivateKey
	sysModelSignEpoch     uint64
	sysCanaryWindow       time.Duration
	sysCanaryMaxDenySpike uint64
	sysReadStatsFn        func(pinDir string) (SysCanaryStats, error)
	sysModelFallbackPath  string

	sysSwapMu           sync.Mutex
	sysModelMu          sync.RWMutex
	activeSysModel      *nn.V2Model
	activeSysModelSHA   string
	sysModelGen         atomic.Uint64
	canaryRollbacks     atomic.Uint64
	sysSigRejects       atomic.Uint64
	sysReplayRejects    atomic.Uint64
	activeSysModelEpoch atomic.Uint64
	minAcceptedEpoch    atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc

	resMu   sync.Mutex
	resSock *net.UDPConn

	adaptMu          sync.Mutex
	lastAnomalyTotal uint64
	microUpdates     atomic.Uint32

	closeOnce sync.Once
}

// WorkerConfig configures a Worker wired into the binary SYNK peer mesh.
type WorkerConfig struct {
	NodeID     string
	RootDir    string
	Runner     Runner
	K0, K1     uint64
	SyncListen string
	Peers      []PeerSyncEndpoint
	AutoAdapt  bool
	// SysPinDir is the pinned BPF map directory used for distributed sys_model hot-swaps.
	// Empty defaults to DefaultSysPinDir ("/sys/fs/bpf/syn4ps3_sys").
	SysPinDir string
	// SysHotSwapFn overrides the sys_model hot-swap hook (tests / custom backends).
	// Nil disables sys_model hot-swapping (incoming sys_model blobs are ignored).
	SysHotSwapFn func(pinDir string, modelID uint8, m nn.V2Model) (uint32, error)
	// SysModelPubKey, when non-nil, enforces fail-closed Ed25519 SYNS envelope
	// verification on incoming BlobKindSysModel payloads.
	SysModelPubKey ed25519.PublicKey
	// SysModelPrivKey, when non-nil, signs outgoing 2,928-byte sys_model payloads
	// in a SYNS envelope before broadcasting over SYNK.
	SysModelPrivKey ed25519.PrivateKey
	// SysModelMinEpoch is the minimum accepted anti-rollback epoch for signed
	// SYNS v2 sys_model envelopes. Zero accepts v1 envelopes as epoch 0.
	SysModelMinEpoch uint64
	// SysModelSignEpoch, when > 0 along with SysModelPrivKey, signs outgoing
	// sys_model payloads as SYNS v2 envelopes carrying this epoch.
	SysModelSignEpoch uint64
	// SysCanaryWindow, when > 0, watches LSM deny deltas for this duration after
	// a sys_model hot-swap and automatically rolls back to the previous model on a spike.
	SysCanaryWindow time.Duration
	// SysCanaryMaxDenySpike is the maximum tolerated LSMDeny increase during the
	// canary window (defaults to 5 when 0).
	SysCanaryMaxDenySpike uint64
	// SysReadStatsFn optionally supplies canary stats sampling; nil skips the canary watcher.
	SysReadStatsFn func(pinDir string) (SysCanaryStats, error)
	// SysModelFallbackPath optionally names a model file used as rollback target
	// when no prior in-memory model is available.
	SysModelFallbackPath string
}

// NewWorker constructs a local-only Worker (single-node KV/lock mesh, no peer sync socket).
func NewWorker(nodeID, rootDir string, runner Runner, k0, k1 uint64) (*Worker, error) {
	return NewWorkerWithMesh(nodeID, rootDir, runner, k0, k1, "", nil, false)
}

// NewWorkerWithMesh constructs a Worker wired into a peer-to-peer binary SYNK replication &
// distributed locking mesh with optional background plugin-to-model autonomous adaptation.
func NewWorkerWithMesh(nodeID, rootDir string, runner Runner, k0, k1 uint64, syncListen string, peers []PeerSyncEndpoint, autoAdapt bool) (*Worker, error) {
	return NewWorkerWithConfig(WorkerConfig{
		NodeID:     nodeID,
		RootDir:    rootDir,
		Runner:     runner,
		K0:         k0,
		K1:         k1,
		SyncListen: syncListen,
		Peers:      peers,
		AutoAdapt:  autoAdapt,
	})
}

// NewWorkerWithConfig constructs a Worker from a WorkerConfig.
func NewWorkerWithConfig(cfg WorkerConfig) (*Worker, error) {
	if cfg.RootDir == "" {
		return nil, fmt.Errorf("sandbox root directory must not be empty")
	}
	absRoot, err := filepath.Abs(cfg.RootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve sandbox root: %w", err)
	}
	absRoot = filepath.Clean(absRoot)
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create sandbox root %s: %w", absRoot, err)
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, fmt.Errorf("open sandbox root %s: %w", absRoot, err)
	}
	mesh, err := NewKVMesh(cfg.NodeID, cfg.SyncListen, cfg.Peers, cfg.K0, cfg.K1)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("init binary KV/lock mesh: %w", err)
	}
	sysPinDir := cfg.SysPinDir
	if sysPinDir == "" {
		sysPinDir = DefaultSysPinDir
	}
	resSock, _ := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	baseCtx, baseCancel := context.WithCancel(context.Background())
	w := &Worker{
		nodeID:                cfg.NodeID,
		rootDir:               absRoot,
		root:                  root,
		runner:                cfg.Runner,
		k0:                    cfg.K0,
		k1:                    cfg.K1,
		mesh:                  mesh,
		autoAdapt:             cfg.AutoAdapt,
		allowHostMetric:       true,
		maxFileBytes:          DefaultMaxSandboxFileBytes,
		maxDiskBytes:          DefaultMaxSandboxDiskBytes,
		sysPinDir:             sysPinDir,
		sysHotSwapFn:          cfg.SysHotSwapFn,
		sysModelPubKey:        cfg.SysModelPubKey,
		sysModelPrivKey:       cfg.SysModelPrivKey,
		sysModelSignEpoch:     cfg.SysModelSignEpoch,
		sysCanaryWindow:       cfg.SysCanaryWindow,
		sysCanaryMaxDenySpike: cfg.SysCanaryMaxDenySpike,
		sysReadStatsFn:        cfg.SysReadStatsFn,
		sysModelFallbackPath:  cfg.SysModelFallbackPath,
		ctx:                   baseCtx,
		cancel:                baseCancel,
		resSock:               resSock,
	}
	if w.sysHotSwapFn == nil {
		log.Printf("swarm worker %s: SysHotSwapFn not configured; sys_model blobs will be ignored", cfg.NodeID)
	}
	w.minAcceptedEpoch.Store(cfg.SysModelMinEpoch)
	mesh.SetBlobHandler(w.handleIncomingBlob)
	return w, nil
}

// SetHostMetricsEnabled controls whether SwarmActSysMetrics reads host /proc telemetry
// (loadavg, meminfo, uptime) or returns sandbox-only file counts.
func (w *Worker) SetHostMetricsEnabled(allow bool) {
	w.allowHostMetric = allow
}

// SetSandboxLimits overrides maximum single-file read size and aggregate sandbox disk quota.
func (w *Worker) SetSandboxLimits(maxFileBytes, maxDiskBytes int64) {
	if maxFileBytes > 0 {
		w.maxFileBytes = maxFileBytes
	}
	if maxDiskBytes > 0 {
		w.maxDiskBytes = maxDiskBytes
	}
}

// decodeV2ModelRaw decodes the deterministic 2,928-byte little-endian binary v2_model
// layout produced by ExportModelRaw/v2_core.h into an nn.V2Model and validates it.
func decodeV2ModelRaw(raw []byte) (nn.V2Model, error) {
	if len(raw) != v2ModelRawSize {
		return nn.V2Model{}, fmt.Errorf("raw v2_model must be %d bytes, got %d", v2ModelRawSize, len(raw))
	}
	var m nn.V2Model
	off := 0
	for h := range nn.V2H1Dim {
		for i := range wire.V2InDim {
			m.W1[h][i] = int8(raw[off])
			off++
		}
	}
	for h := range nn.V2H1Dim {
		m.B1[h] = int32(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
	}
	for j := range nn.V2H2Dim {
		for h := range nn.V2H1Dim {
			m.W2[j][h] = int8(raw[off])
			off++
		}
	}
	for j := range nn.V2H2Dim {
		m.B2[j] = int32(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
	}
	for o := range wire.V2OutDim {
		for j := range nn.V2H2Dim {
			m.W3[o][j] = int8(raw[off])
			off++
		}
	}
	for o := range wire.V2OutDim {
		m.B3[o] = int32(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
	}
	m.Shift1 = binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	m.Shift2 = binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	m.Shift3 = binary.LittleEndian.Uint32(raw[off : off+4])
	off += 4
	m.Flags = binary.LittleEndian.Uint32(raw[off : off+4])
	if err := m.Validate(); err != nil {
		return nn.V2Model{}, err
	}
	return m, nil
}

// encodeV2ModelRaw serializes m into the exact 2,928-byte little-endian v2_model layout.
func encodeV2ModelRaw(m nn.V2Model) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, v2ModelRawSize)
	for h := range nn.V2H1Dim {
		for i := range wire.V2InDim {
			out = append(out, byte(m.W1[h][i]))
		}
	}
	var tmp [4]byte
	putU32 := func(v uint32) {
		binary.LittleEndian.PutUint32(tmp[:], v)
		out = append(out, tmp[:]...)
	}
	for h := range nn.V2H1Dim {
		putU32(uint32(m.B1[h]))
	}
	for j := range nn.V2H2Dim {
		for h := range nn.V2H1Dim {
			out = append(out, byte(m.W2[j][h]))
		}
	}
	for j := range nn.V2H2Dim {
		putU32(uint32(m.B2[j]))
	}
	for o := range wire.V2OutDim {
		for j := range nn.V2H2Dim {
			out = append(out, byte(m.W3[o][j]))
		}
	}
	for o := range wire.V2OutDim {
		putU32(uint32(m.B3[o]))
	}
	putU32(m.Shift1)
	putU32(m.Shift2)
	putU32(m.Shift3)
	putU32(m.Flags)
	if len(out) != v2ModelRawSize {
		return nil, fmt.Errorf("encoded v2_model size %d != %d", len(out), v2ModelRawSize)
	}
	return out, nil
}

// loadSysModelRaw accepts signed "SYNS" envelopes, raw 2,928-byte binary, or
// JSON-encoded nn.V2Model bytes and returns validated 2,928-byte raw v2_model
// bytes. When SysModelPrivKey is configured the raw model is returned wrapped
// in a fresh SYNS envelope ready for broadcast over SYNK.
func (w *Worker) loadSysModelRaw(data []byte) ([]byte, error) {
	payload := data
	if nn.IsSignedSysModelEnvelope(data) {
		raw, _, _, err := nn.UnwrapSysModelPayload(data, w.sysModelPubKey)
		if err != nil {
			return nil, err
		}
		payload = raw
	}
	var raw []byte
	if len(payload) == v2ModelRawSize {
		if _, err := decodeV2ModelRaw(payload); err == nil {
			raw = payload
		}
	}
	if raw == nil {
		trimmed := strings.TrimSpace(string(payload))
		if strings.HasPrefix(trimmed, "{") {
			var m nn.V2Model
			if err := json.Unmarshal(payload, &m); err != nil {
				return nil, fmt.Errorf("decode sys_model JSON: %w", err)
			}
			enc, err := encodeV2ModelRaw(m)
			if err != nil {
				return nil, err
			}
			raw = enc
		} else {
			if _, err := decodeV2ModelRaw(payload); err != nil {
				return nil, err
			}
			raw = payload
		}
	}
	if len(w.sysModelPrivKey) > 0 {
		if w.sysModelSignEpoch > 0 {
			return nn.SignSysModelRawWithEpoch(raw, w.sysModelPrivKey, w.sysModelSignEpoch)
		}
		return nn.SignSysModelRaw(raw, w.sysModelPrivKey)
	}
	return raw, nil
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
		w.mesh.Put(shortKVKey("blob:model:"+w.nodeID), []byte(fmt.Sprintf("model=%d,slot=%d,bytes=%d,sha=%x", modelID, nextSlot, len(data), sum[:4])))
		return nil

	case wire.BlobKindSysModel:
		floor := w.minAcceptedEpoch.Load()
		payload, _, epoch, _, err := nn.UnwrapSysModelPayloadWithEpoch(data, w.sysModelPubKey, floor)
		if err != nil {
			if errors.Is(err, nn.ErrSysModelEpochRollback) {
				w.sysReplayRejects.Add(1)
			} else {
				w.sysSigRejects.Add(1)
			}
			log.Printf("swarm worker %s: rejecting sys_model blob %q: %v", w.nodeID, name, err)
			return fmt.Errorf("sys_model signature verification failed: %w", err)
		}
		m, err := decodeV2ModelRaw(payload)
		if err != nil {
			return err
		}
		swapFn := w.sysHotSwapFn
		if swapFn == nil {
			log.Printf("swarm worker %s: ignoring sys_model blob %q: no SysHotSwapFn configured", w.nodeID, name)
			return nil
		}
		pinDir := w.sysPinDir
		if pinDir == "" {
			pinDir = DefaultSysPinDir
		}
		readStats := w.sysReadStatsFn
		var before SysCanaryStats
		haveBefore := false
		w.sysSwapMu.Lock()
		if w.sysCanaryWindow > 0 && readStats != nil {
			if st, serr := readStats(pinDir); serr == nil {
				before = st
				haveBefore = true
			}
		}
		// Re-check the anti-rollback floor under the swap lock in case a newer
		// epoch landed while this blob was being verified.
		if curFloor := w.minAcceptedEpoch.Load(); epoch < curFloor {
			w.sysSwapMu.Unlock()
			w.sysReplayRejects.Add(1)
			log.Printf("swarm worker %s: rejecting sys_model blob %q: epoch %d < floor %d", w.nodeID, name, epoch, curFloor)
			return fmt.Errorf("sys_model epoch rollback: epoch %d < minEpoch %d", epoch, curFloor)
		}
		prevModel, prevSHA := w.sysModelState()
		prevEpoch := w.activeSysModelEpoch.Load()
		nextSlot, err := swapFn(pinDir, modelID, m)
		if err != nil {
			w.sysSwapMu.Unlock()
			return err
		}
		newSHA := nn.SHA256Hex(payload)
		gen := w.sysModelGen.Add(1)
		mCopy := m
		w.sysModelMu.Lock()
		w.activeSysModel = &mCopy
		w.activeSysModelSHA = newSHA
		w.sysModelMu.Unlock()
		if epoch > 0 {
			w.activeSysModelEpoch.Store(epoch)
			w.raiseMinAcceptedEpoch(epoch)
		}
		w.sysSwapMu.Unlock()
		if w.sysCanaryWindow > 0 && haveBefore {
			go w.watchSysCanary(pinDir, modelID, swapFn, readStats, before, prevModel, prevSHA, gen, prevEpoch, epoch)
		}
		sum := sha256.Sum256(payload)
		w.mesh.Put(shortKVKey(fmt.Sprintf("blob:sys_model:%s:%d", w.nodeID, modelID)),
			[]byte(fmt.Sprintf("model=%d,slot=%d,bytes=%d,sha=%x", modelID, nextSlot, len(payload), sum[:4])))
		return nil

	default: // wire.BlobKindFile
		base := filepath.Base(name)
		if base == "." || base == ".." || base == "" || base == string(os.PathSeparator) {
			return fmt.Errorf("invalid blob file name %q", name)
		}
		rel := filepath.Join("blobs", base)
		if err := w.writeFileAtomic(rel, data); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		w.mesh.Put(shortKVKey("blob:file:"+w.nodeID+":"+base), []byte(fmt.Sprintf("bytes=%d,sha=%x", len(data), sum[:4])))
		return nil
	}
}

func (w *Worker) sysModelState() (*nn.V2Model, string) {
	w.sysModelMu.RLock()
	defer w.sysModelMu.RUnlock()
	if w.activeSysModel == nil {
		return nil, ""
	}
	m := *w.activeSysModel
	return &m, w.activeSysModelSHA
}

// ActiveSysModelSHA256 returns the SHA-256 hex digest of the currently active sys_model.
func (w *Worker) ActiveSysModelSHA256() string {
	w.sysModelMu.RLock()
	defer w.sysModelMu.RUnlock()
	return w.activeSysModelSHA
}

// CanaryRollbacks returns the number of automatic sys_model canary rollbacks performed.
func (w *Worker) CanaryRollbacks() uint64 {
	return w.canaryRollbacks.Load()
}

// SysSigRejects returns the number of incoming sys_model blobs rejected for signature failure.
func (w *Worker) SysSigRejects() uint64 {
	return w.sysSigRejects.Load()
}

// SysReplayRejects returns the number of incoming sys_model blobs rejected for
// anti-rollback epoch violations (replayed or stale epochs).
func (w *Worker) SysReplayRejects() uint64 {
	return w.sysReplayRejects.Load()
}

// ActiveSysModelEpoch returns the anti-rollback epoch of the currently active
// signed sys_model (0 for v1 or unsigned models).
func (w *Worker) ActiveSysModelEpoch() uint64 {
	return w.activeSysModelEpoch.Load()
}

// raiseMinAcceptedEpoch monotonically raises the accepted epoch floor to at
// least epoch.
func (w *Worker) raiseMinAcceptedEpoch(epoch uint64) {
	for {
		cur := w.minAcceptedEpoch.Load()
		if cur >= epoch {
			return
		}
		if w.minAcceptedEpoch.CompareAndSwap(cur, epoch) {
			return
		}
	}
}

// watchSysCanary monitors LSMDeny growth after a sys_model hot-swap and rolls back
// to the previous model on a spike beyond SysCanaryMaxDenySpike.
func (w *Worker) watchSysCanary(
	pinDir string,
	modelID uint8,
	swapFn func(string, uint8, nn.V2Model) (uint32, error),
	readStats func(string) (SysCanaryStats, error),
	before SysCanaryStats,
	prevModel *nn.V2Model,
	prevSHA string,
	gen uint64,
	prevEpoch uint64,
	newEpoch uint64,
) {
	timer := time.NewTimer(w.sysCanaryWindow)
	defer timer.Stop()
	select {
	case <-w.ctx.Done():
		return
	case <-timer.C:
	}
	after, err := readStats(pinDir)
	if err != nil {
		return
	}
	maxSpike := w.sysCanaryMaxDenySpike
	if maxSpike == 0 {
		maxSpike = 5
	}
	if after.LSMDeny < before.LSMDeny || after.LSMDeny-before.LSMDeny <= maxSpike {
		return
	}
	if prevModel == nil {
		fallbackPath := w.sysModelFallbackPath
		if fallbackPath == "" {
			return
		}
		data, rerr := os.ReadFile(fallbackPath)
		if rerr != nil {
			return
		}
		raw, _, _, rerr := nn.UnwrapSysModelPayload(data, w.sysModelPubKey)
		if rerr != nil {
			return
		}
		fm, derr := decodeV2ModelRaw(raw)
		if derr != nil {
			return
		}
		prevModel = &fm
		prevSHA = nn.SHA256Hex(raw)
	}
	// Serialize rollback with incoming swaps; only roll back if a newer swap has
	// not superseded this generation.
	w.sysSwapMu.Lock()
	if w.sysModelGen.Load() != gen {
		w.sysSwapMu.Unlock()
		return
	}
	if _, err := swapFn(pinDir, modelID, *prevModel); err != nil {
		w.sysSwapMu.Unlock()
		log.Printf("swarm worker %s: sys_model canary rollback failed: %v", w.nodeID, err)
		return
	}
	pm := *prevModel
	w.sysModelMu.Lock()
	w.activeSysModel = &pm
	w.activeSysModelSHA = prevSHA
	w.sysModelMu.Unlock()
	w.activeSysModelEpoch.Store(prevEpoch)
	// Keep the bad epoch from immediately re-applying after rollback.
	if newEpoch > 0 {
		w.raiseMinAcceptedEpoch(newEpoch + 1)
	}
	w.sysModelGen.Add(1)
	w.sysSwapMu.Unlock()
	w.canaryRollbacks.Add(1)
	log.Printf("swarm worker %s: sys_model canary rollback (lsm_deny %d -> %d, spike=%d > %d)",
		w.nodeID, before.LSMDeny, after.LSMDeny, after.LSMDeny-before.LSMDeny, maxSpike)
}

func shortKVKey(k string) string {
	if len(k) <= wire.KVSyncMaxKey {
		return k
	}
	sum := sha256.Sum256([]byte(k))
	suffix := ":" + hex.EncodeToString(sum[:6])
	return k[:wire.KVSyncMaxKey-len(suffix)] + suffix
}

// Mesh exposes the worker's binary KV/lock replication mesh for diagnostics or tests.
func (w *Worker) Mesh() *KVMesh {
	return w.mesh
}

// RotateAuthKey updates the active 128-bit SipHash-2-4 key used by the worker to sign
// SwarmResult frames and propagates the rotation (with optional grace key) to the SYNK mesh.
func (w *Worker) RotateAuthKey(newK0, newK1 uint64, keepPrev bool) error {
	if newK0 == 0 && newK1 == 0 {
		return wire.ErrZeroAuthKey
	}
	w.keyMu.Lock()
	w.k0, w.k1 = newK0, newK1
	w.keyMu.Unlock()
	if w.mesh != nil {
		return w.mesh.RotateAuthKey(newK0, newK1, keepPrev)
	}
	return nil
}

// Close shuts down the worker's peer replication mesh, reply socket, and os.Root handle.
func (w *Worker) Close() error {
	var firstErr error
	w.closeOnce.Do(func() {
		if w.cancel != nil {
			w.cancel()
		}
		if w.mesh != nil {
			if err := w.mesh.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		w.resMu.Lock()
		if w.resSock != nil {
			if err := w.resSock.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
			w.resSock = nil
		}
		w.resMu.Unlock()
		if w.root != nil {
			if err := w.root.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

// Run consumes v2_swarm_rb dispatch events, drains zero-drop cold-ARP fallbacks from v2_fwd_rb,
// and optionally drives background plugin-to-model autonomous micro-updates until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	if w.runner == nil {
		return fmt.Errorf("worker requires a live V2Runner")
	}
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		_ = w.Close()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		w.runFwdFallbackLoop(runCtx)
	}()
	if w.autoAdapt {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.runAutoAdaptLoop(runCtx)
		}()
	}

	// Bounded worker pool prevents slow mesh ops (lock acquire / blob sync) from stalling ringbuf drains.
	evCh := make(chan wire.SwarmEvent, 64)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-runCtx.Done():
					return
				case ev, ok := <-evCh:
					if !ok {
						return
					}
					start := time.Now()
					res := w.ExecuteContext(runCtx, ev)
					res.ExecUS = uint32(time.Since(start).Microseconds())
					if ev.ReplyPort != 0 && ev.SrcIP != nil {
						w.sendResult(ev.SrcIP, ev.ReplyPort, res)
					}
				}
			}
		}()
	}

	err := w.runner.WatchSwarmEvents(runCtx, func(ev wire.SwarmEvent) bool {
		select {
		case evCh <- ev:
		case <-runCtx.Done():
			return false
		}
		return true
	})
	close(evCh)
	return err
}

// runFwdFallbackLoop drains complete 272B frames handed off by XDP on BPF_FIB_LKUP_RET_NO_NEIGH
// and sends them through a normal Linux UDP socket—forcing kernel ARP resolution with zero drops.
func (w *Worker) runFwdFallbackLoop(ctx context.Context) {
	sock, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		fmt.Fprintf(os.Stderr, "syn4ps3 worker: open fwd fallback UDP socket: %v\n", err)
		return
	}
	defer sock.Close()

	_ = w.runner.WatchFwdFallbacks(ctx, func(ev wire.FwdFallbackEvent) bool {
		if ev.DstIP != nil && ev.DstPort != 0 && len(ev.Frame) == wire.V2FrameSize {
			_ = sock.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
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
			w.adaptMu.Unlock()
			if needsAdapt {
				if _, _, _, aerr := w.applyCoordinatedMicroUpdate(ctx, nn.SwarmActNetPolicy, 8, 8); aerr == nil {
					w.adaptMu.Lock()
					if totalAnom > w.lastAnomalyTotal {
						w.lastAnomalyTotal = totalAnom
					}
					w.adaptMu.Unlock()
				}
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
	w.keyMu.RLock()
	k0, k1 := w.k0, w.k1
	w.keyMu.RUnlock()
	payload := res.MarshalSigned(k0, k1)
	dst := &net.UDPAddr{IP: dstIP, Port: int(replyPort)}
	w.resMu.Lock()
	sock := w.resSock
	if sock != nil {
		_ = sock.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := sock.WriteToUDP(payload, dst)
		w.resMu.Unlock()
		if err != nil {
			fmt.Fprintf(os.Stderr, "syn4ps3 worker: send SwarmResult to %s: %v\n", dst, err)
		}
		return
	}
	w.resMu.Unlock()
	conn, err := net.DialUDP("udp", nil, dst)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syn4ps3 worker: dial SwarmResult %s: %v\n", dst, err)
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := conn.Write(payload); err != nil {
		fmt.Fprintf(os.Stderr, "syn4ps3 worker: write SwarmResult %s: %v\n", dst, err)
	}
}

// Execute runs the binary action class decoded by the XDP neural router using a background context.
func (w *Worker) Execute(ev wire.SwarmEvent) wire.SwarmResult {
	return w.ExecuteContext(context.Background(), ev)
}

// ExecuteContext runs the binary action class decoded by the XDP neural router honoring ctx cancellation.
func (w *Worker) ExecuteContext(ctx context.Context, ev wire.SwarmEvent) wire.SwarmResult {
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
		cleanRel, err := cleanSandboxRelPath(string(rel), false)
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		content, fi, err := w.readFileBounded(cleanRel, w.maxFileBytes)
		if err != nil {
			res.Status = classifySandboxErr(err)
			return res
		}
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
		cleanRel, err := cleanSandboxRelPath(string(rel), false)
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		if err := w.writeFileAtomic(cleanRel, data); err != nil {
			res.Status = classifySandboxErr(err)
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
		cleanRel, err := cleanSandboxRelPath(string(rel), false)
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		data, _, err := w.readFileBounded(cleanRel, w.maxFileBytes)
		if err != nil {
			res.Status = classifySandboxErr(err)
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
		cleanRel, err := cleanSandboxRelPath(sub, true)
		if err != nil {
			res.Status = wire.SwarmStatusSandbox
			return res
		}
		f, err := w.root.Open(cleanRel)
		if err != nil {
			res.Status = classifySandboxErr(err)
			return res
		}
		entries, err := f.ReadDir(256)
		_ = f.Close()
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
		vec, summary := collectKernelMetricsVector(w.root, w.allowHostMetric)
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
				if i >= wire.V2MaxPlugins {
					break
				}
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
			nextSlot, newConf, token, err := w.applyCoordinatedMicroUpdate(ctx, targetClass, biasDelta, confStep)
			if err != nil {
				if strings.Contains(err.Error(), "busy") {
					res.Status = wire.SwarmStatusBusy
				} else {
					res.Status = wire.SwarmStatusIO
				}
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
			} else if kStr == "sys_model" || strings.HasPrefix(kStr, "sys_model:") {
				blobKind = wire.BlobKindSysModel
				if len(val) >= 1 {
					modelID = val[0] & (sysMaxModels - 1)
				}
				var rel string
				if strings.HasPrefix(kStr, "sys_model:") {
					rel = strings.TrimPrefix(kStr, "sys_model:")
				} else if len(val) > 1 {
					rel = string(val[1:])
				}
				if rel == "" {
					res.Status = wire.SwarmStatusInvalid
					return res
				}
				cleanRel, rerr := cleanSandboxRelPath(rel, false)
				if rerr != nil {
					res.Status = wire.SwarmStatusSandbox
					return res
				}
				fileBytes, _, rerr := w.readFileBounded(cleanRel, w.maxFileBytes)
				if rerr != nil {
					res.Status = classifySandboxErr(rerr)
					return res
				}
				payload, err = w.loadSysModelRaw(fileBytes)
				if err != nil {
					res.Status = wire.SwarmStatusInvalid
					copyData(&res, []byte(err.Error()))
					return res
				}
				blobName = fmt.Sprintf("sys_model-%d.bin", modelID)
			} else if strings.HasPrefix(kStr, "file:") {
				rel := strings.TrimPrefix(kStr, "file:")
				cleanRel, rerr := cleanSandboxRelPath(rel, false)
				if rerr != nil {
					res.Status = wire.SwarmStatusSandbox
					return res
				}
				payload, _, err = w.readFileBounded(cleanRel, w.maxFileBytes)
				if err != nil {
					res.Status = classifySandboxErr(err)
					return res
				}
				blobKind = wire.BlobKindFile
				blobName = filepath.Base(cleanRel)
			} else {
				res.Status = wire.SwarmStatusInvalid
				return res
			}

			acked, hashHex, chunks, serr := w.mesh.SendBlob(ctx, blobName, blobKind, modelID, payload)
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
			if len(key) == 0 || len(key) > wire.KVSyncMaxKey || len(val) > wire.KVSyncMaxVal {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
			ts := w.mesh.Put(kStr, val)
			if ts == 0 {
				res.Status = wire.SwarmStatusInvalid
				return res
			}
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
			if ttlMS > uint32(maxLockTTL.Milliseconds()) {
				ttlMS = uint32(maxLockTTL.Milliseconds())
			}
			dec := w.mesh.AcquireLock(ctx, kStr, time.Duration(ttlMS)*time.Millisecond)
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

var errSandboxEscape = errors.New("path escapes sandbox")

func cleanSandboxRelPath(relPath string, allowDot bool) (string, error) {
	if relPath == "" || strings.ContainsRune(relPath, '\x00') {
		return "", fmt.Errorf("%w: empty or NUL path", errSandboxEscape)
	}
	if filepath.IsAbs(relPath) || strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, "\\") {
		return "", fmt.Errorf("%w: absolute path %q", errSandboxEscape, relPath)
	}
	cleaned := filepath.Clean(relPath)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("%w: traversal %q", errSandboxEscape, relPath)
	}
	if !allowDot && cleaned == "." {
		return "", fmt.Errorf("%w: root directory target forbidden", errSandboxEscape)
	}
	return cleaned, nil
}

func classifySandboxErr(err error) uint8 {
	if errors.Is(err, errSandboxEscape) {
		return wire.SwarmStatusSandbox
	}
	if os.IsNotExist(err) {
		return wire.SwarmStatusNotFound
	}
	msg := err.Error()
	if strings.Contains(msg, "escapes from parent") || strings.Contains(msg, "path escapes") {
		return wire.SwarmStatusSandbox
	}
	return wire.SwarmStatusIO
}

func (w *Worker) readFileBounded(cleanRel string, maxBytes int64) ([]byte, os.FileInfo, error) {
	f, err := w.root.Open(cleanRel)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fi, fmt.Errorf("non-regular file %q rejected in sandbox", cleanRel)
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSandboxFileBytes
	}
	if fi.Size() > maxBytes {
		return nil, fi, fmt.Errorf("file %q exceeds sandbox read cap (%d > %d)", cleanRel, fi.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fi, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fi, fmt.Errorf("file %q exceeded sandbox read cap %d", cleanRel, maxBytes)
	}
	return data, fi, nil
}

func (w *Worker) sandboxDiskUsage() int64 {
	var total int64
	_ = filepath.WalkDir(w.rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if fi, serr := d.Info(); serr == nil {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func (w *Worker) writeFileAtomic(cleanRel string, data []byte) error {
	if int64(len(data)) > w.maxFileBytes {
		return fmt.Errorf("write exceeds sandbox max file size (%d > %d)", len(data), w.maxFileBytes)
	}
	if w.maxDiskBytes > 0 && w.sandboxDiskUsage()+int64(len(data)) > w.maxDiskBytes {
		return fmt.Errorf("sandbox disk quota exceeded (%d bytes)", w.maxDiskBytes)
	}
	dir := filepath.Dir(cleanRel)
	if dir != "." && dir != "" {
		if err := w.root.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpName := ".syn4ps3-tmp-" + hex.EncodeToString(rnd[:])
	tmpRel := tmpName
	if dir != "." && dir != "" {
		tmpRel = filepath.Join(dir, tmpName)
	}
	f, err := w.root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = w.root.Remove(tmpRel)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = w.root.Remove(tmpRel)
		return err
	}
	if err := f.Close(); err != nil {
		_ = w.root.Remove(tmpRel)
		return err
	}
	if err := w.root.Rename(tmpRel, cleanRel); err != nil {
		_ = w.root.Remove(tmpRel)
		return err
	}
	return nil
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

func collectKernelMetricsVector(root *os.Root, allowHostMetrics bool) ([wire.V2InDim]int8, []byte) {
	var load1, memAvailPct, uptimeSec float64
	if allowHostMetrics {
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
	}
	var fileCount int
	if root != nil {
		if f, err := root.Open("."); err == nil {
			if entries, rerr := f.ReadDir(256); rerr == nil {
				fileCount = len(entries)
			}
			_ = f.Close()
		}
	}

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
	fileFeat := clamp(float64(fileCount)*10.0 - 40.0)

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
	binary.BigEndian.PutUint32(summary[16:20], uint32(fileCount))
	return vec, summary[:]
}
