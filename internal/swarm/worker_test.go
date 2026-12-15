package swarm

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

type stubRunner struct{}

func (stubRunner) Stats() (wire.V2Stats, error) { return wire.V2Stats{}, nil }
func (stubRunner) WatchSwarmEvents(ctx context.Context, handler func(wire.SwarmEvent) bool) error {
	return nil
}
func (stubRunner) WatchFwdFallbacks(ctx context.Context, handler func(wire.FwdFallbackEvent) bool) error {
	return nil
}
func (stubRunner) LoadPluginWithAdapt(slot uint32, moduleName string, param0, param1, adaptThresh, adaptStep uint32, extraParam ...uint32) error {
	return nil
}
func (stubRunner) UnloadPlugin(slot uint32) error                       { return nil }
func (stubRunner) ConfigurePluginAdapt(slot, thresh, step uint32) error { return nil }
func (stubRunner) PluginTelemetry(modelID uint8) ([]wire.PluginSlotTelemetry, wire.ModelRuntimeState, error) {
	return nil, wire.ModelRuntimeState{}, nil
}
func (stubRunner) ApplyMicroUpdate(modelID, neuron uint8, w3Delta [nn.V2H2Dim]int8, b3Delta int32, newConfThreshold uint8) (uint32, uint8, error) {
	return 0, 0, nil
}
func (stubRunner) ExportModelRaw(modelID uint8) ([]byte, error)              { return nil, nil }
func (stubRunner) HotSwapModelRaw(modelID uint8, raw []byte) (uint32, error) { return 0, nil }

func testSysModel() nn.V2Model {
	var m nn.V2Model
	m.W1[2][3] = -7
	m.W1[31][63] = 127
	m.B1[5] = 123456
	m.B1[31] = -654321
	m.W2[4][7] = 42
	m.W2[15][31] = -128
	m.B2[3] = -98765
	m.B2[15] = 4321
	m.W3[6][9] = -128
	m.W3[7][15] = 99
	m.B3[2] = 777
	m.B3[7] = -1234
	m.Shift1 = 7
	m.Shift2 = 9
	m.Shift3 = 11
	m.Flags = nn.V2FlagGELULUT | nn.V2FlagResidual
	return m
}

func TestWorkerSandboxAndPrimitives(t *testing.T) {
	dir := t.TempDir()
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	w, err := NewWorker("test-node", dir, nil, k0, k1)
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	// 1. Write inside sandbox
	opWrite, err := wire.EncodeBinaryOperand([]byte("sub/data.txt"), []byte("hello-xdp"))
	if err != nil {
		t.Fatalf("EncodeBinaryOperand: %v", err)
	}
	res := w.Execute(wire.SwarmEvent{TaskSeq: 1, PredClass: nn.SwarmActFSWrite, Operand: opWrite})
	if res.Status != wire.SwarmStatusOK {
		t.Fatalf("FSWrite failed: status=%d", res.Status)
	}

	// 2. Read back
	opRead, _ := wire.EncodeBinaryOperand([]byte("sub/data.txt"), nil)
	res = w.Execute(wire.SwarmEvent{TaskSeq: 2, PredClass: nn.SwarmActFSRead, Operand: opRead})
	if res.Status != wire.SwarmStatusOK || string(res.Data[:res.DataLen]) != "hello-xdp" {
		t.Fatalf("FSRead mismatch: status=%d data=%q", res.Status, string(res.Data[:res.DataLen]))
	}

	// 3. Path traversal escape MUST be blocked with SwarmStatusSandbox
	opEscape, _ := wire.EncodeBinaryOperand([]byte("../../etc/passwd"), nil)
	res = w.Execute(wire.SwarmEvent{TaskSeq: 3, PredClass: nn.SwarmActFSRead, Operand: opEscape})
	if res.Status != wire.SwarmStatusSandbox {
		t.Fatalf("expected SwarmStatusSandbox (%d) for traversal, got %d", wire.SwarmStatusSandbox, res.Status)
	}

	// 4. KV put + get
	opPut, _ := wire.EncodeBinaryOperand([]byte("state_k"), []byte("v123"))
	res = w.Execute(wire.SwarmEvent{TaskSeq: 4, PredClass: nn.SwarmActKVState, Subop: 1, Operand: opPut})
	if res.Status != wire.SwarmStatusOK {
		t.Fatalf("KV put failed: status=%d", res.Status)
	}
	opGet, _ := wire.EncodeBinaryOperand([]byte("state_k"), nil)
	res = w.Execute(wire.SwarmEvent{TaskSeq: 5, PredClass: nn.SwarmActKVState, Subop: 0, Operand: opGet})
	if res.Status != wire.SwarmStatusOK || string(res.Data[:res.DataLen]) != "v123" {
		t.Fatalf("KV get mismatch: status=%d data=%q", res.Status, string(res.Data[:res.DataLen]))
	}

	// 5. Kernel /proc metrics vector
	res = w.Execute(wire.SwarmEvent{TaskSeq: 6, PredClass: nn.SwarmActSysMetrics})
	if res.Status != wire.SwarmStatusOK || res.DataLen != 20 {
		t.Fatalf("SysMetrics failed: status=%d len=%d", res.Status, res.DataLen)
	}
}

func TestCoordinatorReturnPathForgeryAndReplayRejection(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := NewCoordinator([]NodeEndpoint{{Name: "n1", Addr: "127.0.0.1:9998"}}, k0, k1, 200*time.Millisecond, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer coord.Close()

	// Register a pending slot for TaskSeq=55 from 127.0.0.1
	ch := make(chan wire.SwarmResult, 1)
	key := pendingKey{ip: "127.0.0.1", taskSeq: 55}
	coord.pendMu.Lock()
	coord.pending[key] = ch
	coord.pendMu.Unlock()

	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(coord.ReplyPort())}
	conn, err := net.DialUDP("udp4", nil, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// 1. Inject forged SwarmResult (wrong SipHash key) -> must be dropped
	forged := (wire.SwarmResult{TaskSeq: 55, Action: 1, Status: wire.SwarmStatusOK, DataLen: 4}).MarshalSigned(k0^0xff, k1)
	_, _ = conn.Write(forged)
	time.Sleep(25 * time.Millisecond)

	select {
	case got := <-ch:
		t.Fatalf("forged SwarmResult should not have been delivered: %+v", got)
	default:
	}

	// 2. Inject authentic signed SwarmResult -> must be delivered
	valid := wire.SwarmResult{TaskSeq: 55, Action: 1, Status: wire.SwarmStatusOK, DataLen: 3}
	copy(valid.Data[:], []byte("ok!"))
	validBytes := valid.MarshalSigned(k0, k1)
	_, _ = conn.Write(validBytes)

	select {
	case got := <-ch:
		if string(got.Data[:got.DataLen]) != "ok!" {
			t.Fatalf("unexpected delivered payload: %q", string(got.Data[:got.DataLen]))
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatalf("timed out waiting for valid signed SwarmResult")
	}

	// 3. Replay exact same signed SwarmResult -> must be rejected as replay
	_, _ = conn.Write(validBytes)
	time.Sleep(25 * time.Millisecond)

	st := coord.ReturnAuthStats()
	if st.ResultAuthRejected < 1 || st.ResultVerified != 1 || st.ResultReplayRejected < 1 {
		t.Fatalf("unexpected ReturnAuthStats: %+v", st)
	}
}

func TestWorkerSandboxSymlinkDotAndLimits(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(dir, "escape.link")); err != nil {
		t.Fatal(err)
	}

	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	w, err := NewWorker("test-node", dir, nil, k0, k1)
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	defer w.Close()

	// 1. Symlink escape outside sandbox root MUST be blocked by os.Root.
	opLink, _ := wire.EncodeBinaryOperand([]byte("escape.link"), nil)
	res := w.Execute(wire.SwarmEvent{TaskSeq: 10, PredClass: nn.SwarmActFSRead, Operand: opLink})
	if res.Status == wire.SwarmStatusOK {
		t.Fatalf("symlink escape read succeeded unexpectedly: %q", string(res.Data[:res.DataLen]))
	}

	// 2. Writing "." MUST be rejected.
	opDot, _ := wire.EncodeBinaryOperand([]byte("."), []byte("bad"))
	res = w.Execute(wire.SwarmEvent{TaskSeq: 11, PredClass: nn.SwarmActFSWrite, Operand: opDot})
	if res.Status != wire.SwarmStatusSandbox {
		t.Fatalf("expected SwarmStatusSandbox for '.' write, got %d", res.Status)
	}

	// 3. Oversized KV key (>64 bytes) MUST be rejected.
	longKey := strings.Repeat("k", 80)
	opLongKey, _ := wire.EncodeBinaryOperand([]byte(longKey), []byte("v"))
	res = w.Execute(wire.SwarmEvent{TaskSeq: 12, PredClass: nn.SwarmActKVState, Subop: 1, Operand: opLongKey})
	if res.Status != wire.SwarmStatusInvalid {
		t.Fatalf("expected SwarmStatusInvalid for >64B KV key, got %d", res.Status)
	}

	// 4. Host metrics flag toggle must return valid 20-byte vector both off (default) and on.
	resOff := w.Execute(wire.SwarmEvent{TaskSeq: 13, PredClass: nn.SwarmActSysMetrics})
	if resOff.Status != wire.SwarmStatusOK || resOff.DataLen != 20 {
		t.Fatalf("SysMetrics(off) failed: status=%d len=%d", resOff.Status, resOff.DataLen)
	}
	w.SetHostMetricsEnabled(true)
	resOn := w.Execute(wire.SwarmEvent{TaskSeq: 14, PredClass: nn.SwarmActSysMetrics})
	if resOn.Status != wire.SwarmStatusOK || resOn.DataLen != 20 {
		t.Fatalf("SysMetrics(on) failed: status=%d len=%d", resOn.Status, resOn.DataLen)
	}
}

func TestWorkerSysModelHotSwapBlob(t *testing.T) {
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	want := testSysModel()
	raw, err := encodeV2ModelRaw(want)
	if err != nil {
		t.Fatalf("encodeV2ModelRaw: %v", err)
	}
	if len(raw) != v2ModelRawSize {
		t.Fatalf("raw length = %d, want %d", len(raw), v2ModelRawSize)
	}
	got, err := decodeV2ModelRaw(raw)
	if err != nil {
		t.Fatalf("decodeV2ModelRaw: %v", err)
	}
	if got != want {
		t.Fatalf("decodeV2ModelRaw mismatch")
	}

	type call struct {
		pinDir string
		model  uint8
		got    nn.V2Model
	}
	calls := make([]call, 0, 1)
	w, err := NewWorkerWithConfig(WorkerConfig{
		NodeID:    "sys-node",
		RootDir:   t.TempDir(),
		K0:        k0,
		K1:        k1,
		SysPinDir: "/tmp/custom-sys-pin",
		SysHotSwapFn: func(pinDir string, modelID uint8, m nn.V2Model) (uint32, error) {
			calls = append(calls, call{pinDir, modelID, m})
			return 1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerWithConfig: %v", err)
	}
	defer w.Close()

	if err := w.handleIncomingBlob("sys_model-2.bin", wire.BlobKindSysModel, 2, raw); err != nil {
		t.Fatalf("handleIncomingBlob sys_model: %v", err)
	}
	if len(calls) != 1 || calls[0].pinDir != "/tmp/custom-sys-pin" || calls[0].model != 2 || calls[0].got != want {
		t.Fatalf("unexpected sysHotSwap call: %+v", calls)
	}

	// Default SysPinDir must be used when unset.
	wDef, err := NewWorkerWithConfig(WorkerConfig{
		NodeID:  "sys-node-def",
		RootDir: t.TempDir(),
		K0:      k0,
		K1:      k1,
		SysHotSwapFn: func(pinDir string, modelID uint8, m nn.V2Model) (uint32, error) {
			calls = append(calls, call{pinDir, modelID, m})
			return 0, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerWithConfig default: %v", err)
	}
	defer wDef.Close()
	if err := wDef.handleIncomingBlob("sys_model-0.bin", wire.BlobKindSysModel, 0, raw); err != nil {
		t.Fatalf("default handleIncomingBlob: %v", err)
	}
	if len(calls) != 2 || calls[1].pinDir != DefaultSysPinDir {
		t.Fatalf("expected default SysPinDir %q, got %+v", DefaultSysPinDir, calls)
	}

	// Invalid length and out-of-range shift must be rejected without invoking hot-swap.
	if err := w.handleIncomingBlob("bad.bin", wire.BlobKindSysModel, 0, raw[:100]); err == nil {
		t.Fatal("short sys_model accepted")
	}
	badShift := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(badShift[v2ModelRawSize-16:v2ModelRawSize-12], nn.V2MaxShift+1)
	if err := w.handleIncomingBlob("bad-shift.bin", wire.BlobKindSysModel, 0, badShift); err == nil {
		t.Fatal("corrupt shift sys_model accepted")
	}
	if len(calls) != 2 {
		t.Fatalf("hot-swap invoked for invalid data: %d calls", len(calls))
	}
}

func TestWorkerBlobSyncSysModelEndToEnd(t *testing.T) {
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	addrs := allocDistinctUDPAddrs(t, 2)
	peers := []PeerSyncEndpoint{{ID: "n1", Addr: addrs[0]}, {ID: "n2", Addr: addrs[1]}}
	want := testSysModel()
	wantRaw, err := encodeV2ModelRaw(want)
	if err != nil {
		t.Fatal(err)
	}

	type capture struct {
		modelID uint8
		model   nn.V2Model
		pinDir  string
	}
	recvCh := make(chan capture, 4)
	recvDir := t.TempDir()
	recv, err := NewWorkerWithConfig(WorkerConfig{
		NodeID:     "n2",
		RootDir:    recvDir,
		Runner:     stubRunner{},
		K0:         k0,
		K1:         k1,
		SyncListen: addrs[1],
		Peers:      peers,
		SysPinDir:  "/tmp/sys-pin-e2e",
		SysHotSwapFn: func(pinDir string, modelID uint8, m nn.V2Model) (uint32, error) {
			recvCh <- capture{modelID, m, pinDir}
			return 1, nil
		},
	})
	if err != nil {
		t.Fatalf("recv worker: %v", err)
	}
	defer recv.Close()

	sendDir := t.TempDir()
	if err := want.SaveJSON(filepath.Join(sendDir, "sys.json")); err != nil {
		t.Fatalf("SaveJSON: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sendDir, "sys.bin"), wantRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	send, err := NewWorkerWithConfig(WorkerConfig{
		NodeID:     "n1",
		RootDir:    sendDir,
		Runner:     stubRunner{},
		K0:         k0,
		K1:         k1,
		SyncListen: addrs[0],
		Peers:      peers,
	})
	if err != nil {
		t.Fatalf("send worker: %v", err)
	}
	defer send.Close()

	// JSON model file -> 2,928-byte raw broadcast to live peer.
	op, err := wire.EncodeBinaryOperand([]byte("sys_model:sys.json"), []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	res := send.Execute(wire.SwarmEvent{TaskSeq: 1, PredClass: nn.SwarmActNetPolicy, Subop: wire.SwarmSubopBlobSync, Operand: op})
	if res.Status != wire.SwarmStatusOK {
		t.Fatalf("blob_sync sys_model JSON failed: status=%d data=%q", res.Status, string(res.Data[:res.DataLen]))
	}
	ack := string(res.Data[:res.DataLen])
	if !strings.Contains(ack, "kind=2") || !strings.Contains(ack, "bytes=2928") || !strings.Contains(ack, "acked=1") {
		t.Fatalf("unexpected ack: %q", ack)
	}
	select {
	case got := <-recvCh:
		if got.modelID != 2 || got.model != want || got.pinDir != "/tmp/sys-pin-e2e" {
			t.Fatalf("receiver hot-swap mismatch: modelID=%d pinDir=%q", got.modelID, got.pinDir)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for JSON sys_model hot-swap")
	}

	// Raw 2,928-byte binary model file must also work.
	opRaw, err := wire.EncodeBinaryOperand([]byte("sys_model:sys.bin"), []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	res = send.Execute(wire.SwarmEvent{TaskSeq: 2, PredClass: nn.SwarmActNetPolicy, Subop: wire.SwarmSubopBlobSync, Operand: opRaw})
	if res.Status != wire.SwarmStatusOK {
		t.Fatalf("blob_sync sys_model raw failed: status=%d data=%q", res.Status, string(res.Data[:res.DataLen]))
	}
	select {
	case got := <-recvCh:
		if got.modelID != 1 || got.model != want {
			t.Fatalf("receiver raw hot-swap mismatch: modelID=%d", got.modelID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for raw sys_model hot-swap")
	}

	// Sandbox escape path must be refused.
	opEsc, err := wire.EncodeBinaryOperand([]byte("sys_model:../escape.json"), []byte{0})
	if err != nil {
		t.Fatal(err)
	}
	res = send.Execute(wire.SwarmEvent{TaskSeq: 3, PredClass: nn.SwarmActNetPolicy, Subop: wire.SwarmSubopBlobSync, Operand: opEsc})
	if res.Status != wire.SwarmStatusSandbox {
		t.Fatalf("expected SwarmStatusSandbox for escape, got %d", res.Status)
	}
}

func TestWorkerSysModelSignedVerifyAndRejectUnsigned(t *testing.T) {
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	pub, priv, err := nn.GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	m := testSysModel()
	raw, err := encodeV2ModelRaw(m)
	if err != nil {
		t.Fatalf("encodeV2ModelRaw: %v", err)
	}
	envelope, err := nn.SignSysModelRaw(raw, priv)
	if err != nil {
		t.Fatalf("SignSysModelRaw: %v", err)
	}
	var mu sync.Mutex
	calls := 0
	w, err := NewWorkerWithConfig(WorkerConfig{
		NodeID:         "signed-node",
		RootDir:        t.TempDir(),
		K0:             k0,
		K1:             k1,
		SysPinDir:      "/tmp/signed-sys-pin",
		SysModelPubKey: pub,
		SysHotSwapFn: func(pinDir string, modelID uint8, got nn.V2Model) (uint32, error) {
			mu.Lock()
			calls++
			mu.Unlock()
			if got != m {
				t.Errorf("hot-swap model mismatch")
			}
			return 1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerWithConfig: %v", err)
	}
	defer w.Close()

	if err := w.handleIncomingBlob("sys_model-2.bin", wire.BlobKindSysModel, 2, envelope); err != nil {
		t.Fatalf("valid signed sys_model rejected: %v", err)
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("hot-swap calls = %d, want 1", gotCalls)
	}
	if got, want := w.ActiveSysModelSHA256(), nn.SHA256Hex(raw); got != want {
		t.Fatalf("ActiveSysModelSHA256 = %q, want %q", got, want)
	}
	if w.SysSigRejects() != 0 {
		t.Fatalf("SysSigRejects = %d, want 0", w.SysSigRejects())
	}

	// Unsigned raw payload must be rejected fail-closed.
	if err := w.handleIncomingBlob("sys_model-0.bin", wire.BlobKindSysModel, 0, raw); err == nil {
		t.Fatal("unsigned sys_model accepted with pub key configured")
	}
	if w.SysSigRejects() != 1 {
		t.Fatalf("SysSigRejects = %d, want 1", w.SysSigRejects())
	}

	// 1-bit tampered signed envelope must be rejected.
	tampered := append([]byte(nil), envelope...)
	tampered[nn.SysModelSignedHeaderBytes] ^= 0x01
	if err := w.handleIncomingBlob("sys_model-1.bin", wire.BlobKindSysModel, 1, tampered); err == nil {
		t.Fatal("tampered signed sys_model accepted")
	}
	if w.SysSigRejects() != 2 {
		t.Fatalf("SysSigRejects = %d, want 2", w.SysSigRejects())
	}
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("hot-swap invoked for rejected payload: calls=%d", gotCalls)
	}
}

func TestWorkerSysModelCanaryAutoRollback(t *testing.T) {
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	m1 := testSysModel()
	m2 := testSysModel()
	m2.W1[0][0] = 5
	raw1, err := encodeV2ModelRaw(m1)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := encodeV2ModelRaw(m2)
	if err != nil {
		t.Fatal(err)
	}

	var denyVal atomic.Uint64
	denyVal.Store(1)
	var mu sync.Mutex
	type swapCall struct {
		modelID uint8
		model   nn.V2Model
	}
	var calls []swapCall
	w, err := NewWorkerWithConfig(WorkerConfig{
		NodeID:                "canary-node",
		RootDir:               t.TempDir(),
		K0:                    k0,
		K1:                    k1,
		SysPinDir:             "/tmp/canary-sys-pin",
		SysCanaryWindow:       40 * time.Millisecond,
		SysCanaryMaxDenySpike: 3,
		SysReadStatsFn: func(pinDir string) (SysCanaryStats, error) {
			return SysCanaryStats{LSMDeny: denyVal.Load()}, nil
		},
		SysHotSwapFn: func(pinDir string, modelID uint8, m nn.V2Model) (uint32, error) {
			mu.Lock()
			calls = append(calls, swapCall{modelID: modelID, model: m})
			mu.Unlock()
			return 1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerWithConfig: %v", err)
	}
	defer w.Close()

	if err := w.handleIncomingBlob("sys_model-1.bin", wire.BlobKindSysModel, 1, raw1); err != nil {
		t.Fatalf("swap M1: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if w.CanaryRollbacks() != 0 {
		t.Fatalf("unexpected rollback after M1: %d", w.CanaryRollbacks())
	}
	if got := w.ActiveSysModelSHA256(); got != nn.SHA256Hex(raw1) {
		t.Fatalf("active sha after M1 = %q, want %q", got, nn.SHA256Hex(raw1))
	}

	// Swap M2 with baseline deny=1, then raise deny to 10 during the canary window.
	if err := w.handleIncomingBlob("sys_model-2.bin", wire.BlobKindSysModel, 2, raw2); err != nil {
		t.Fatalf("swap M2: %v", err)
	}
	denyVal.Store(10)
	deadline := time.Now().Add(2 * time.Second)
	for w.CanaryRollbacks() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if w.CanaryRollbacks() != 1 {
		t.Fatalf("CanaryRollbacks = %d, want 1", w.CanaryRollbacks())
	}
	if got := w.ActiveSysModelSHA256(); got != nn.SHA256Hex(raw1) {
		t.Fatalf("active sha after rollback = %q, want %q", got, nn.SHA256Hex(raw1))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) < 3 {
		t.Fatalf("expected 3 swap calls (M1, M2, rollback M1), got %d: %+v", len(calls), calls)
	}
	last := calls[len(calls)-1]
	if last.model != m1 {
		t.Fatalf("rollback did not invoke hot-swap with M1: %+v", last)
	}
}

func TestWorkerSysModelAntiRollbackEpoch(t *testing.T) {
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	pub, priv, err := nn.GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	rawOf := func(salt byte) []byte {
		m := testSysModel()
		m.W1[0][0] = int8(salt)
		raw, err := encodeV2ModelRaw(m)
		if err != nil {
			t.Fatalf("encodeV2ModelRaw: %v", err)
		}
		return raw
	}
	raw5, raw3, raw6 := rawOf(5), rawOf(3), rawOf(6)

	env5, err := nn.SignSysModelRawWithEpoch(raw5, priv, 5)
	if err != nil {
		t.Fatalf("SignSysModelRawWithEpoch(5): %v", err)
	}
	env3, err := nn.SignSysModelRawWithEpoch(raw3, priv, 3)
	if err != nil {
		t.Fatalf("SignSysModelRawWithEpoch(3): %v", err)
	}
	env6, err := nn.SignSysModelRawWithEpoch(raw6, priv, 6)
	if err != nil {
		t.Fatalf("SignSysModelRawWithEpoch(6): %v", err)
	}

	var mu sync.Mutex
	calls := 0
	w, err := NewWorkerWithConfig(WorkerConfig{
		NodeID:         "epoch-node",
		RootDir:        t.TempDir(),
		K0:             k0,
		K1:             k1,
		SysPinDir:      "/tmp/epoch-sys-pin",
		SysModelPubKey: pub,
		SysHotSwapFn: func(pinDir string, modelID uint8, got nn.V2Model) (uint32, error) {
			mu.Lock()
			calls++
			mu.Unlock()
			return 1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerWithConfig: %v", err)
	}
	defer w.Close()

	// Epoch 5 swaps cleanly.
	if err := w.handleIncomingBlob("sys_model-5.bin", wire.BlobKindSysModel, 1, env5); err != nil {
		t.Fatalf("epoch 5 swap rejected: %v", err)
	}
	if got := w.ActiveSysModelEpoch(); got != 5 {
		t.Fatalf("ActiveSysModelEpoch = %d, want 5", got)
	}

	// Replayed validly-signed epoch 3 must be rejected without swapping.
	if err := w.handleIncomingBlob("sys_model-3.bin", wire.BlobKindSysModel, 1, env3); err == nil {
		t.Fatal("replayed epoch 3 blob accepted")
	}
	if got := w.SysReplayRejects(); got != 1 {
		t.Fatalf("SysReplayRejects = %d, want 1", got)
	}
	if got := w.ActiveSysModelEpoch(); got != 5 {
		t.Fatalf("ActiveSysModelEpoch after replay = %d, want 5", got)
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("hot-swap calls after replay = %d, want 1", gotCalls)
	}

	// Epoch 6 swaps cleanly.
	if err := w.handleIncomingBlob("sys_model-6.bin", wire.BlobKindSysModel, 1, env6); err != nil {
		t.Fatalf("epoch 6 swap rejected: %v", err)
	}
	if got := w.ActiveSysModelEpoch(); got != 6 {
		t.Fatalf("ActiveSysModelEpoch = %d, want 6", got)
	}
	mu.Lock()
	gotCalls = calls
	mu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("hot-swap calls = %d, want 2", gotCalls)
	}
	if got := w.SysReplayRejects(); got != 1 {
		t.Fatalf("SysReplayRejects after epoch 6 = %d, want 1", got)
	}
}
