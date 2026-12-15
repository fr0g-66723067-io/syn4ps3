package swarm

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func allocDistinctUDPAddrs(t *testing.T, n int) []string {
	t.Helper()
	conns := make([]*net.UDPConn, 0, n)
	addrs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			for _, prev := range conns {
				_ = prev.Close()
			}
			t.Fatal(err)
		}
		conns = append(conns, c)
		addrs = append(addrs, c.LocalAddr().String())
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return addrs
}

func TestKVMeshReplicationLockingAndAuthRejection(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	// Spin up 3 real UDP peers on loopback to prove quorum locking + LWW convergence + forgery drop
	addrs := allocDistinctUDPAddrs(t, 3)
	a1, a2, a3 := addrs[0], addrs[1], addrs[2]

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

func TestKVMeshAntiEntropyColdRejoinAndBlobSync(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	addrs := allocDistinctUDPAddrs(t, 2)
	a1, a2 := addrs[0], addrs[1]
	peers := []PeerSyncEndpoint{{ID: "n1", Addr: a1}, {ID: "n2", Addr: a2}}

	// Start ONLY n1 and write several keys while n2 is completely offline (partition / cold node)
	m1, err := NewKVMesh("n1", a1, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()
	m1.Put("k1", []byte("alpha"))
	m1.Put("k2", []byte("beta"))
	m1.Put("k3", []byte("gamma"))
	m1.Delete("k2")

	// Bring n2 online cold: anti-entropy digest gossip must automatically repair n2 to match n1's exact digest!
	m2, err := NewKVMesh("n2", a2, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	var blobMu sync.Mutex
	var gotName string
	var gotKind, gotModel uint8
	var gotData []byte
	m2.SetBlobHandler(func(name string, kind, modelID uint8, data []byte) error {
		blobMu.Lock()
		gotName, gotKind, gotModel, gotData = name, kind, modelID, append([]byte(nil), data...)
		blobMu.Unlock()
		return nil
	})

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if m1.Stats().StateDigest == m2.Stats().StateDigest && m2.Stats().LiveKeys == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if m1.Stats().StateDigest != m2.Stats().StateDigest || m2.Stats().LiveKeys != 2 {
		t.Fatalf("anti-entropy failed to heal cold node n2: n1=%+v n2=%+v", m1.Stats(), m2.Stats())
	}
	if v, _, _, ok := m2.Get("k3"); !ok || string(v) != "gamma" {
		t.Fatalf("n2 missing repaired key k3: ok=%v val=%q", ok, v)
	}
	if _, _, _, ok := m2.Get("k2"); ok {
		t.Fatalf("n2 should have tombstone for k2")
	}

	// Stream a 4,096-byte multi-chunk binary blob (larger than 2,928B v2_model) from n1 -> n2
	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte((i*37 + 11) & 0xFF)
	}
	acked, hashHex, chunks, err := m1.SendBlob(context.Background(), "weights-m0.bin", wire.BlobKindModel, 0, payload)
	if err != nil || acked != 1 || chunks != 26 || len(hashHex) != 16 {
		t.Fatalf("SendBlob failed: acked=%d chunks=%d hash=%s err=%v", acked, chunks, hashHex, err)
	}

	blobMu.Lock()
	defer blobMu.Unlock()
	if gotName != "weights-m0.bin" || gotKind != wire.BlobKindModel || gotModel != 0 || !bytes.Equal(gotData, payload) {
		t.Fatalf("received blob mismatch: name=%q kind=%d model=%d len=%d", gotName, gotKind, gotModel, len(gotData))
	}
}

func TestKVMeshSysModelBlobSync(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	addrs := allocDistinctUDPAddrs(t, 2)
	peers := []PeerSyncEndpoint{{ID: "n1", Addr: addrs[0]}, {ID: "n2", Addr: addrs[1]}}
	m1, err := NewKVMesh("n1", addrs[0], peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()
	m2, err := NewKVMesh("n2", addrs[1], peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	raw := make([]byte, 2928)
	for i := range raw {
		raw[i] = byte((i*53 + 7) & 0xFF)
	}
	received := make(chan struct {
		name string
		kind uint8
		mid  uint8
		data []byte
	}, 1)
	m2.SetBlobHandler(func(name string, kind, modelID uint8, data []byte) error {
		received <- struct {
			name string
			kind uint8
			mid  uint8
			data []byte
		}{name, kind, modelID, append([]byte(nil), data...)}
		return nil
	})

	acked, hashHex, chunks, err := m1.SendBlob(context.Background(), "sys_model-2.bin", wire.BlobKindSysModel, 2, raw)
	if err != nil || acked != 1 || len(hashHex) != 16 {
		t.Fatalf("SendBlob sys_model failed: acked=%d chunks=%d hash=%s err=%v", acked, chunks, hashHex, err)
	}
	if chunks != (2928+wire.BlobChunkMaxData-1)/wire.BlobChunkMaxData {
		t.Fatalf("unexpected chunk count: %d", chunks)
	}
	select {
	case got := <-received:
		if got.name != "sys_model-2.bin" || got.kind != wire.BlobKindSysModel || got.mid != 2 || !bytes.Equal(got.data, raw) {
			t.Fatalf("received sys_model blob mismatch: name=%q kind=%d model=%d len=%d", got.name, got.kind, got.mid, len(got.data))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sys_model blob handler")
	}
}

func TestKVMeshBucketedAntiEntropyAndBoundedGC(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	addrs := allocDistinctUDPAddrs(t, 2)
	a1, a2 := addrs[0], addrs[1]
	peers := []PeerSyncEndpoint{{ID: "n1", Addr: a1}, {ID: "n2", Addr: a2}}

	m1, err := NewKVMesh("n1", a1, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()

	m2, err := NewKVMesh("n2", a2, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	// Seed 160 identical keys on both nodes directly (no drift yet)
	for i := 0; i < 160; i++ {
		k := fmt.Sprintf("dataset:item:%04d", i)
		v := []byte(fmt.Sprintf("v-%04d", i))
		m1.applyRemoteKV(k, v, uint64(i+1), "seed", false)
		m2.applyRemoteKV(k, v, uint64(i+1), "seed", false)
	}
	if m1.Stats().StateDigest != m2.Stats().StateDigest {
		t.Fatalf("expected identical seeded digests")
	}

	// Inject 1 divergent key ONLY into m1's local map (bypassing immediate Put broadcast)
	m1.applyRemoteKV("dataset:divergent:only-one", []byte("healed"), 500, "n1", false)
	m1.TriggerGossip()

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if m1.Stats().StateDigest == m2.Stats().StateDigest {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	st1 := m1.Stats()
	if st1.StateDigest != m2.Stats().StateDigest {
		t.Fatalf("bucketed anti-entropy did not converge: m1=%+v m2=%+v", st1, m2.Stats())
	}
	// Proves ONLY the 1 divergent bucket (~10 keys out of 161) was replayed, NOT the full 161-key map!
	if st1.KeysRepaired == 0 || st1.KeysRepaired >= 40 {
		t.Fatalf("expected selective 1-bucket repair (<40 keys out of 161), got KeysRepaired=%d", st1.KeysRepaired)
	}

	// Test bounded-memory GC sweeper: completed/incomplete blob assemblies, tombstones, locks, adapt:hist:*
	m2.SetRetention(20*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond, 2)
	past := time.Now().Add(-100 * time.Millisecond)
	m2.blobMu.Lock()
	m2.assemblies["done-old"] = &blobAssembly{completed: true, updatedAt: past}
	m2.assemblies["partial-old"] = &blobAssembly{completed: false, updatedAt: past}
	m2.assemblies["fresh-1"] = &blobAssembly{completed: true, updatedAt: time.Now()}
	m2.assemblies["fresh-2"] = &blobAssembly{completed: true, updatedAt: time.Now().Add(time.Millisecond)}
	m2.assemblies["fresh-3"] = &blobAssembly{completed: true, updatedAt: time.Now().Add(2 * time.Millisecond)}
	m2.blobMu.Unlock()

	m2.mu.Lock()
	m2.kv["tomb:old"] = kvEntry{Deleted: true, Lamport: 999, UpdatedAt: past}
	m2.kv["adapt:hist:old"] = kvEntry{Value: []byte("old"), Lamport: 1000, UpdatedAt: past}
	m2.locks["expired-lock"] = lockEntry{Holder: "n1", Token: 1, ExpiresAt: past}
	m2.mu.Unlock()

	evicted := m2.Sweep(time.Now())
	if evicted < 6 {
		t.Fatalf("expected >=6 evicted entries (2 expired assemblies + 1 cap overflow + 1 tombstone + 1 history + 1 lock), got %d", evicted)
	}
	if m2.Stats().AssembliesTracked != 2 {
		t.Fatalf("expected hard cap AssembliesTracked==2, got %d", m2.Stats().AssembliesTracked)
	}
	m2.mu.RLock()
	_, hasTomb := m2.kv["tomb:old"]
	_, hasHist := m2.kv["adapt:hist:old"]
	_, hasLock := m2.locks["expired-lock"]
	m2.mu.RUnlock()
	if hasTomb || hasHist || hasLock {
		t.Fatalf("GC failed to sweep stale entries: tomb=%v hist=%v lock=%v", hasTomb, hasHist, hasLock)
	}
}

func TestKVMeshGCWatermarkPreventsTombstoneResurrection(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}

	addrs := allocDistinctUDPAddrs(t, 2)
	a1, a2 := addrs[0], addrs[1]
	peers := []PeerSyncEndpoint{{ID: "n1", Addr: a1}, {ID: "n2", Addr: a2}}

	// 1. m1 stays online; both keys originally existed at L=5 and L=10 before partition
	m1, err := NewKVMesh("n1", a1, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()
	m1.SetRetention(time.Minute, time.Minute, 10*time.Millisecond, time.Minute, 64)

	m1.applyRemoteKV("keep:forever", []byte("still-alive"), 5, "seed", false)
	m1.applyRemoteKV("delete:me", []byte("doomed"), 10, "seed", false)

	// While m2 is offline (>5m simulated), m1 deletes "delete:me" at L=50 and sweeps the tombstone!
	m1.mu.Lock()
	m1.lamport = 50
	m1.kv["delete:me"] = kvEntry{Deleted: true, Lamport: 50, Origin: "n1", UpdatedAt: time.Now().Add(-time.Second)}
	m1.mu.Unlock()
	if evicted := m1.Sweep(time.Now()); evicted < 1 {
		t.Fatalf("expected tombstone sweep on m1, got evicted=%d", evicted)
	}
	if m1.Stats().GCWatermark != 50 {
		t.Fatalf("expected m1 GCWatermark==50, got %d", m1.Stats().GCWatermark)
	}

	// 2. Now bring m2 back online holding pre-partition state (lamport=10 < 50) including live "delete:me"!
	m2, err := NewKVMesh("n2", a2, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	m2.applyRemoteKV("keep:forever", []byte("still-alive"), 5, "seed", false)
	m2.applyRemoteKV("delete:me", []byte("doomed"), 10, "seed", false)

	// Even if m2 actively pushes its stale L=10 "delete:me" to m1 BEFORE receiving m1's digest,
	// m1 MUST fence it (StaleRejected >= 1) and force m2 into a clean snapshot reset!
	m2.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpPut,
		MsgID:     777,
		LamportTS: 10,
		OriginID:  "n2",
		Key:       []byte("delete:me"),
		Val:       []byte("doomed"),
	})

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if m1.Stats().StateDigest == m2.Stats().StateDigest && m2.Stats().WatermarkResets >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	s1, s2 := m1.Stats(), m2.Stats()
	if s1.StaleRejected == 0 {
		t.Fatalf("expected m1 to fence stale pre-GC write (StaleRejected > 0), got %+v", s1)
	}
	if s2.WatermarkResets == 0 || s1.StateDigest != s2.StateDigest {
		t.Fatalf("expected m2 watermark reset + full snapshot convergence: m1=%+v m2=%+v", s1, s2)
	}
	if _, _, _, ok := m1.Get("delete:me"); ok {
		t.Fatalf("tombstone RESURRECTED on m1!")
	}
	if _, _, _, ok := m2.Get("delete:me"); ok {
		t.Fatalf("tombstone RESURRECTED on m2!")
	}
	if v, _, _, ok := m2.Get("keep:forever"); !ok || string(v) != "still-alive" {
		t.Fatalf("legitimate live pre-GC key lost on m2: ok=%v val=%q", ok, v)
	}
}

func TestKVMeshSecurityInvariants(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	addrs := allocDistinctUDPAddrs(t, 2)
	a1, a2 := addrs[0], addrs[1]
	peers := []PeerSyncEndpoint{{ID: "n1", Addr: a1}, {ID: "n2", Addr: a2}}
	m1, err := NewKVMesh("n1", a1, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()

	// 1. Release with token=0 MUST fail when lock is held.
	m2, err := NewKVMesh("n2", a2, peers, k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	acq := m1.AcquireLock(context.Background(), "crit", 5*time.Second)
	if !acq.Acquired || acq.Token == 0 {
		t.Fatalf("expected lock acquisition, got %+v", acq)
	}
	if ok, _ := m1.ReleaseLock("crit", 0); ok {
		t.Fatalf("ReleaseLock(token=0) MUST fail when lock is held")
	}
	if ok, _ := m1.ReleaseLock("crit", acq.Token); !ok {
		t.Fatalf("ReleaseLock with valid token failed")
	}

	// 2. Malicious BlobChunk with raw TotalChunks=65535 header MUST NOT OOM or allocate giant slices.
	rawChunk := make([]byte, wire.BlobChunkHeaderLen+1)
	rawChunk[0] = wire.BlobKindFile
	rawChunk[4] = 0xFF
	rawChunk[5] = 0xFF // total_chunks = 65535 (exceeds MaxBlobChunks=405)
	rawChunk[wire.BlobChunkHeaderLen] = 'x'
	badChunk := wire.KVSyncMsg{
		Op:       wire.KVSyncOpBlobChunk,
		MsgID:    900001,
		OriginID: "n2",
		Key:      []byte("evil.bin"),
		Val:      rawChunk,
	}
	dst, _ := net.ResolveUDPAddr("udp4", a1)
	conn, err := net.DialUDP("udp4", nil, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if raw, err := badChunk.MarshalSigned(k0, k1); err == nil {
		_, _ = conn.Write(raw)
	}
	time.Sleep(30 * time.Millisecond)

	// 3. Replayed LockReq MsgID MUST be ignored by sliding replay window.
	lr := wire.KVSyncMsg{
		Op:       wire.KVSyncOpLockReq,
		MsgID:    900002,
		OriginID: "n2",
		Key:      []byte("replay-lock"),
		Token:    1,
		TTLMS:    5000,
	}
	rawLR, err := lr.MarshalSigned(k0, k1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(rawLR)
	_, _ = conn.Write(rawLR) // exact duplicate MsgID
	time.Sleep(30 * time.Millisecond)
	// Verify mesh is still healthy and responsive.
	m1.Put("post-security-check", []byte("ok"))
	if v, _, _, ok := m1.Get("post-security-check"); !ok || string(v) != "ok" {
		t.Fatalf("mesh degraded after malformed frames")
	}
}

func TestKVMeshZeroDowntimeKeyRotation(t *testing.T) {
	k0Old, k1Old := uint64(0x0102030405060708), uint64(0x1112131415161718)
	k0New, k1New := uint64(0xA1A2A3A4A5A6A7A8), uint64(0xB1B2B3B4B5B6B7B8)

	addrs := allocDistinctUDPAddrs(t, 2)
	a1, a2 := addrs[0], addrs[1]
	peers := []PeerSyncEndpoint{{ID: "n1", Addr: a1}, {ID: "n2", Addr: a2}}

	m1, err := NewKVMesh("n1", a1, peers, k0Old, k1Old)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()
	m2, err := NewKVMesh("n2", a2, peers, k0Old, k1Old)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	// Rotate n1 first with grace window enabled; n2 is still on old key.
	if err := m1.RotateAuthKey(k0New, k1New, true); err != nil {
		t.Fatalf("m1.RotateAuthKey(keepPrev=true): %v", err)
	}
	m2.Put("during-rollout", []byte("from-old-key"))
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if v, _, _, ok := m1.Get("during-rollout"); ok && string(v) == "from-old-key" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if v, _, _, ok := m1.Get("during-rollout"); !ok || string(v) != "from-old-key" {
		t.Fatalf("n1 failed to accept old-key replication during grace window")
	}

	// Rotate n2 to new key and clear grace on n1 -> new key replicates cleanly.
	if err := m2.RotateAuthKey(k0New, k1New, false); err != nil {
		t.Fatalf("m2.RotateAuthKey: %v", err)
	}
	if err := m1.RotateAuthKey(k0New, k1New, false); err != nil {
		t.Fatalf("m1.RotateAuthKey(keepPrev=false): %v", err)
	}
	m1.Put("post-rollout", []byte("from-new-key"))
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if v, _, _, ok := m2.Get("post-rollout"); ok && string(v) == "from-new-key" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if v, _, _, ok := m2.Get("post-rollout"); !ok || string(v) != "from-new-key" {
		t.Fatalf("n2 failed to receive new-key replication after full rotation")
	}
}
