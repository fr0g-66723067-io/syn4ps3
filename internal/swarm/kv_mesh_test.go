package swarm

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestKVMeshReplicationLockingAndAuthRejection(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	// Spin up 3 real UDP peers on loopback to prove quorum locking + LWW convergence + forgery drop
	c1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	a1 := c1.LocalAddr().String()
	c1.Close()

	c2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	a2 := c2.LocalAddr().String()
	c2.Close()

	c3, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	a3 := c3.LocalAddr().String()
	c3.Close()

	allPeers := []PeerSyncEndpoint{
		{ID: "n1", Addr: a1},
		{ID: "n2", Addr: a2},
		{ID: "n3", Addr: a3},
	}

	m1, err := NewKVMesh("n1", a1, allPeers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()

	m2, err := NewKVMesh("n2", a2, allPeers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	m3, err := NewKVMesh("n3", a3, allPeers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m3.Close()

	// 1. Replicated Put on n1 converges to n2 and n3 with identical SipHash state digest
	m1.Put("policy:epoch", []byte("42"))
	m2.Put("model:slot", []byte("slot-1"))

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if m1.Stats().StateDigest == m2.Stats().StateDigest &&
			m2.Stats().StateDigest == m3.Stats().StateDigest &&
			m3.Stats().LiveKeys == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if m1.Stats().StateDigest != m3.Stats().StateDigest || m3.Stats().LiveKeys != 2 {
		t.Fatalf("mesh did not converge: n1=%+v n2=%+v n3=%+v", m1.Stats(), m2.Stats(), m3.Stats())
	}
	if v, _, _, ok := m3.Get("policy:epoch"); !ok || string(v) != "42" {
		t.Fatalf("n3 missing replicated key: ok=%v val=%q", ok, v)
	}

	// 2. Replicated tombstone delete converges across all 3 nodes
	m3.Delete("policy:epoch")
	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, _, _, ok := m1.Get("policy:epoch"); !ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, _, ok := m1.Get("policy:epoch"); ok {
		t.Fatalf("tombstone delete did not replicate to n1")
	}

	// 3. Distributed quorum lock acquisition, contention rejection, fencing token monotonicity, and lease release
	ctx := context.Background()
	d1 := m1.AcquireLock(ctx, "adapt-weights", 2*time.Second)
	if !d1.Acquired || d1.Holder != "n1" || d1.Token == 0 {
		t.Fatalf("n1 failed to acquire lock: %+v", d1)
	}
	d2 := m2.AcquireLock(ctx, "adapt-weights", 2*time.Second)
	if d2.Acquired || d2.Holder != "n1" || d2.Token != d1.Token {
		t.Fatalf("n2 should have been denied lock held by n1: %+v", d2)
	}
	// Wrong node / stale token cannot release n1's lock
	if ok, _ := m2.ReleaseLock("adapt-weights", d1.Token); ok {
		t.Fatalf("n2 must not be able to release n1's lock")
	}
	if ok, _ := m1.ReleaseLock("adapt-weights", d1.Token+999); ok {
		t.Fatalf("mismatched fencing token must not release lock")
	}
	if ok, _ := m1.ReleaseLock("adapt-weights", d1.Token); !ok {
		t.Fatalf("n1 failed to release its own lock")
	}
	time.Sleep(30 * time.Millisecond)
	d3 := m2.AcquireLock(ctx, "adapt-weights", 200*time.Millisecond)
	if !d3.Acquired || d3.Holder != "n2" || d3.Token <= d1.Token {
		t.Fatalf("n2 should acquire lock with strictly higher fencing token (>%d): %+v", d1.Token, d3)
	}

	// 4. Automatic lease expiry prevents deadlock without explicit release
	time.Sleep(240 * time.Millisecond)
	d4 := m3.AcquireLock(ctx, "adapt-weights", 2*time.Second)
	if !d4.Acquired || d4.Holder != "n3" || d4.Token <= d3.Token {
		t.Fatalf("n3 should acquire lock after n2 lease expired: %+v", d4)
	}

	// 5. Forged SYNK frame with wrong SipHash key is rejected and counted
	forged, err := (wire.KVSyncMsg{
		Op:        wire.KVSyncOpPut,
		MsgID:     999,
		LamportTS: 999999,
		OriginID:  "evil",
		Key:       []byte("pwned"),
		Val:       []byte("yes"),
	}).MarshalSigned(k0^1, k1)
	if err != nil {
		t.Fatal(err)
	}
	rawConn, err := net.Dial("udp4", a1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn.Write(forged)
	rawConn.Close()

	time.Sleep(30 * time.Millisecond)
	if _, _, _, ok := m1.Get("pwned"); ok {
		t.Fatalf("forged SYNK frame should have been rejected")
	}
	if m1.Stats().AuthRejected == 0 {
		t.Fatalf("expected AuthRejected > 0 on n1")
	}
}
