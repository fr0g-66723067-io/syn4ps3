package swarm

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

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
	res := w.Execute(synbpf.SwarmEvent{TaskSeq: 1, PredClass: nn.SwarmActFSWrite, Operand: opWrite})
	if res.Status != wire.SwarmStatusOK {
		t.Fatalf("FSWrite failed: status=%d", res.Status)
	}

	// 2. Read back
	opRead, _ := wire.EncodeBinaryOperand([]byte("sub/data.txt"), nil)
	res = w.Execute(synbpf.SwarmEvent{TaskSeq: 2, PredClass: nn.SwarmActFSRead, Operand: opRead})
	if res.Status != wire.SwarmStatusOK || string(res.Data[:res.DataLen]) != "hello-xdp" {
		t.Fatalf("FSRead mismatch: status=%d data=%q", res.Status, string(res.Data[:res.DataLen]))
	}

	// 3. Path traversal escape MUST be blocked with SwarmStatusSandbox
	opEscape, _ := wire.EncodeBinaryOperand([]byte("../../etc/passwd"), nil)
	res = w.Execute(synbpf.SwarmEvent{TaskSeq: 3, PredClass: nn.SwarmActFSRead, Operand: opEscape})
	if res.Status != wire.SwarmStatusSandbox {
		t.Fatalf("expected SwarmStatusSandbox (%d) for traversal, got %d", wire.SwarmStatusSandbox, res.Status)
	}

	// 4. KV put + get
	opPut, _ := wire.EncodeBinaryOperand([]byte("state_k"), []byte("v123"))
	res = w.Execute(synbpf.SwarmEvent{TaskSeq: 4, PredClass: nn.SwarmActKVState, Subop: 1, Operand: opPut})
	if res.Status != wire.SwarmStatusOK {
		t.Fatalf("KV put failed: status=%d", res.Status)
	}
	opGet, _ := wire.EncodeBinaryOperand([]byte("state_k"), nil)
	res = w.Execute(synbpf.SwarmEvent{TaskSeq: 5, PredClass: nn.SwarmActKVState, Subop: 0, Operand: opGet})
	if res.Status != wire.SwarmStatusOK || string(res.Data[:res.DataLen]) != "v123" {
		t.Fatalf("KV get mismatch: status=%d data=%q", res.Status, string(res.Data[:res.DataLen]))
	}

	// 5. Kernel /proc metrics vector
	res = w.Execute(synbpf.SwarmEvent{TaskSeq: 6, PredClass: nn.SwarmActSysMetrics})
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
	res := w.Execute(synbpf.SwarmEvent{TaskSeq: 10, PredClass: nn.SwarmActFSRead, Operand: opLink})
	if res.Status == wire.SwarmStatusOK {
		t.Fatalf("symlink escape read succeeded unexpectedly: %q", string(res.Data[:res.DataLen]))
	}

	// 2. Writing "." MUST be rejected.
	opDot, _ := wire.EncodeBinaryOperand([]byte("."), []byte("bad"))
	res = w.Execute(synbpf.SwarmEvent{TaskSeq: 11, PredClass: nn.SwarmActFSWrite, Operand: opDot})
	if res.Status != wire.SwarmStatusSandbox {
		t.Fatalf("expected SwarmStatusSandbox for '.' write, got %d", res.Status)
	}

	// 3. Oversized KV key (>64 bytes) MUST be rejected.
	longKey := strings.Repeat("k", 80)
	opLongKey, _ := wire.EncodeBinaryOperand([]byte(longKey), []byte("v"))
	res = w.Execute(synbpf.SwarmEvent{TaskSeq: 12, PredClass: nn.SwarmActKVState, Subop: 1, Operand: opLongKey})
	if res.Status != wire.SwarmStatusInvalid {
		t.Fatalf("expected SwarmStatusInvalid for >64B KV key, got %d", res.Status)
	}

	// 4. Host metrics flag toggle must return valid 20-byte vector both off (default) and on.
	resOff := w.Execute(synbpf.SwarmEvent{TaskSeq: 13, PredClass: nn.SwarmActSysMetrics})
	if resOff.Status != wire.SwarmStatusOK || resOff.DataLen != 20 {
		t.Fatalf("SysMetrics(off) failed: status=%d len=%d", resOff.Status, resOff.DataLen)
	}
	w.SetHostMetricsEnabled(true)
	resOn := w.Execute(synbpf.SwarmEvent{TaskSeq: 14, PredClass: nn.SwarmActSysMetrics})
	if resOn.Status != wire.SwarmStatusOK || resOn.DataLen != 20 {
		t.Fatalf("SysMetrics(on) failed: status=%d len=%d", resOn.Status, resOn.DataLen)
	}
}
