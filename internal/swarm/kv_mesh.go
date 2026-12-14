package swarm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// PeerSyncEndpoint identifies a peer swarm node's binary SYNK UDP address.
type PeerSyncEndpoint struct {
	ID   string
	Addr string
	udp  *net.UDPAddr
}

const (
	// KVMeshBuckets partitions the SYNK keyspace into 16 deterministic buckets for
	// hierarchical anti-entropy repair (only divergent buckets are retransmitted).
	KVMeshBuckets = 16

	defaultCompletedAssemblyTTL  = 60 * time.Second
	defaultIncompleteAssemblyTTL = 15 * time.Second
	defaultTombstoneTTL          = 5 * time.Minute
	defaultHistoryTTL            = 10 * time.Minute
	defaultMaxAssemblies         = 256
	defaultMaxKVEntries          = 4096
	defaultMaxLocks              = 512
	maxLockTTL                   = 5 * time.Minute
	maxLamportSafe               = math.MaxUint64 / 2
	syncRespMinInterval          = 50 * time.Millisecond
)

type kvEntry struct {
	Value     []byte
	Lamport   uint64
	Origin    string
	Deleted   bool
	UpdatedAt time.Time
}

type lockEntry struct {
	Holder    string
	Token     uint64
	ExpiresAt time.Time
	Pending   bool
}

type peerMsgReplay struct {
	maxID  uint32
	bitmap uint64
	seenAt time.Time
}

func (r *peerMsgReplay) accept(id uint32, now time.Time) bool {
	if id == 0 {
		return true
	}
	r.seenAt = now
	if r.maxID == 0 && r.bitmap == 0 {
		r.maxID = id
		r.bitmap = 1
		return true
	}
	diff := int32(id - r.maxID)
	if diff > 0 {
		shift := uint32(diff)
		if shift >= 64 {
			r.bitmap = 1
		} else {
			r.bitmap = (r.bitmap << shift) | 1
		}
		r.maxID = id
		return true
	}
	behind := uint32(-diff)
	if behind >= 64 {
		return false
	}
	bit := uint64(1) << behind
	if r.bitmap&bit != 0 {
		return false
	}
	r.bitmap |= bit
	return true
}

func remainingMS(exp time.Time) uint32 {
	rem := time.Until(exp).Milliseconds()
	if rem <= 0 {
		return 0
	}
	if rem > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(rem)
}

// LockDecision reports the outcome of a distributed lock acquire/release/status operation.
type LockDecision struct {
	LockName    string `json:"lock_name"`
	Acquired    bool   `json:"acquired"`
	Held        bool   `json:"held"`
	Holder      string `json:"holder"`
	Token       uint64 `json:"token"`
	RemainingMS uint32 `json:"remaining_ms"`
}

// KVMeshStats summarizes live peer-to-peer binary replication, bucketed anti-entropy & GC telemetry.
type KVMeshStats struct {
	NodeID             string `json:"node_id"`
	LiveKeys           uint32 `json:"live_keys"`
	ActiveLocks        uint32 `json:"active_locks"`
	LamportTS          uint64 `json:"lamport_ts"`
	StateDigest        uint64 `json:"state_digest"`
	SyncSent           uint64 `json:"sync_sent"`
	SyncApplied        uint64 `json:"sync_applied"`
	AuthRejected       uint64 `json:"auth_rejected"`
	AntiEntropyRepairs uint64 `json:"anti_entropy_repairs"`
	KeysRepaired       uint64 `json:"keys_repaired"`
	BlobsReceived      uint64 `json:"blobs_received"`
	AssembliesTracked  uint32 `json:"assemblies_tracked"`
	EvictedEntries     uint64 `json:"evicted_entries"`
	GCWatermark        uint64 `json:"gc_watermark"`
	WatermarkResets    uint64 `json:"watermark_resets"`
	StaleRejected      uint64 `json:"stale_rejected"`
	PeerCount          uint32 `json:"peer_count"`
}

// BlobReceiveHandler is invoked when a multi-KB binary blob or 2,928-byte v2_model finishes
// SHA-256-verified chunk reassembly over the binary SYNK mesh.
type BlobReceiveHandler func(name string, kind, modelID uint8, data []byte) error

type blobAssembly struct {
	kind        uint8
	modelID     uint8
	totalChunks uint16
	hashPrefix  uint64
	chunks      map[uint16][]byte
	completed   bool
	updatedAt   time.Time
}

type lockVote struct {
	granted     bool
	holder      string
	token       uint64
	remainingMS uint32
}

// KVMesh implements a lightweight, SipHash-2-4 authenticated binary LWW KV replication
// and quorum distributed lease-locking protocol ("SYNK") directly between swarm nodes.
type KVMesh struct {
	nodeID  string
	keyMu   sync.RWMutex
	k0, k1  uint64
	prevK0  uint64
	prevK1  uint64
	peers   []PeerSyncEndpoint
	peerIPs map[string]struct{}
	conn    *net.UDPConn

	msgSeq          atomic.Uint32
	sentCnt         atomic.Uint64
	appCnt          atomic.Uint64
	authRej         atomic.Uint64
	aeRepairs       atomic.Uint64
	keysRep         atomic.Uint64
	blobsRecv       atomic.Uint64
	evictedCnt      atomic.Uint64
	watermarkResets atomic.Uint64
	staleRej        atomic.Uint64

	completedTTL  time.Duration
	incompleteTTL time.Duration
	tombstoneTTL  time.Duration
	historyTTL    time.Duration
	maxAssemblies int
	maxKVEntries  int
	maxLocks      int

	mu            sync.RWMutex
	lamport       uint64
	gcWatermark   uint64
	lastToken     uint64
	kv            map[string]kvEntry
	locks         map[string]lockEntry
	lockHighToken map[string]uint64

	voteMu sync.Mutex
	votes  map[uint32]chan lockVote

	aeMu         sync.Mutex
	lastSyncReq  map[string]time.Time
	lastSyncResp map[string]time.Time
	peerReplays  map[string]*peerMsgReplay

	blobMu      sync.Mutex
	assemblies  map[string]*blobAssembly
	blobAcks    map[uint64][]chan string
	blobHandler BlobReceiveHandler

	wg       sync.WaitGroup
	stopOnce sync.Once
	done     chan struct{}
}

// NewKVMesh constructs a binary KV/lock replication mesh. If listenAddr is empty,
// the mesh operates in local-only mode without opening a UDP sync socket.
func NewKVMesh(nodeID, listenAddr string, peers []PeerSyncEndpoint, k0, k1 uint64) (*KVMesh, error) {
	if k0 == 0 && k1 == 0 {
		return nil, wire.ErrZeroAuthKey
	}
	if len(nodeID) > wire.KVSyncMaxOriginLen {
		return nil, fmt.Errorf("nodeID %q exceeds %d bytes", nodeID, wire.KVSyncMaxOriginLen)
	}
	resolved := make([]PeerSyncEndpoint, 0, len(peers))
	peerIPs := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		if p.Addr == "" || p.ID == nodeID {
			continue
		}
		ua, err := net.ResolveUDPAddr("udp4", p.Addr)
		if err != nil {
			return nil, fmt.Errorf("resolve peer %s (%s): %w", p.ID, p.Addr, err)
		}
		p.udp = ua
		resolved = append(resolved, p)
		peerIPs[ua.IP.String()] = struct{}{}
	}

	var conn *net.UDPConn
	if listenAddr != "" {
		la, err := net.ResolveUDPAddr("udp4", listenAddr)
		if err != nil {
			return nil, fmt.Errorf("resolve sync listen %s: %w", listenAddr, err)
		}
		c, err := net.ListenUDP("udp4", la)
		if err != nil {
			return nil, fmt.Errorf("listen sync udp %s: %w", listenAddr, err)
		}
		conn = c
	}

	m := &KVMesh{
		nodeID:        nodeID,
		k0:            k0,
		k1:            k1,
		peers:         resolved,
		peerIPs:       peerIPs,
		conn:          conn,
		completedTTL:  defaultCompletedAssemblyTTL,
		incompleteTTL: defaultIncompleteAssemblyTTL,
		tombstoneTTL:  defaultTombstoneTTL,
		historyTTL:    defaultHistoryTTL,
		maxAssemblies: defaultMaxAssemblies,
		maxKVEntries:  defaultMaxKVEntries,
		maxLocks:      defaultMaxLocks,
		kv:            make(map[string]kvEntry),
		locks:         make(map[string]lockEntry),
		lockHighToken: make(map[string]uint64),
		votes:         make(map[uint32]chan lockVote),
		lastSyncReq:   make(map[string]time.Time),
		lastSyncResp:  make(map[string]time.Time),
		peerReplays:   make(map[string]*peerMsgReplay),
		assemblies:    make(map[string]*blobAssembly),
		blobAcks:      make(map[uint64][]chan string),
		done:          make(chan struct{}),
	}
	seed := uint32((time.Now().UnixMilli()) & 0x7FFFFFFF)
	if seed < 1000 {
		seed = 1000
	}
	m.msgSeq.Store(seed)
	if conn != nil {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.recvLoop()
		}()
		if len(resolved) > 0 {
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				m.antiEntropyLoop()
			}()
		}
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.maintenanceLoop()
	}()
	return m, nil
}

// SetBlobHandler registers the callback invoked when a SHA-256 verified multi-KB binary blob arrives.
func (m *KVMesh) SetBlobHandler(fn BlobReceiveHandler) {
	m.blobMu.Lock()
	m.blobHandler = fn
	m.blobMu.Unlock()
}

func (m *KVMesh) antiEntropyLoop() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-ticker.C:
			m.TriggerGossip()
		}
	}
}

// SetRetention overrides GC TTLs and assembly caps (useful for tuning or fast deterministic tests).
func (m *KVMesh) SetRetention(completedAssemblyTTL, incompleteAssemblyTTL, tombstoneTTL, historyTTL time.Duration, maxAssemblies int) {
	m.blobMu.Lock()
	if completedAssemblyTTL > 0 {
		m.completedTTL = completedAssemblyTTL
	}
	if incompleteAssemblyTTL > 0 {
		m.incompleteTTL = incompleteAssemblyTTL
	}
	if maxAssemblies > 0 {
		m.maxAssemblies = maxAssemblies
	}
	m.blobMu.Unlock()

	m.mu.Lock()
	if tombstoneTTL > 0 {
		m.tombstoneTTL = tombstoneTTL
	}
	if historyTTL > 0 {
		m.historyTTL = historyTTL
	}
	m.mu.Unlock()
}

func (m *KVMesh) maintenanceLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.done:
			return
		case now := <-ticker.C:
			m.Sweep(now)
		}
	}
}

// Sweep enforces bounded memory across blob assembly markers, expired locks, old tombstones,
// and historical adaptation audit keys.
func (m *KVMesh) Sweep(now time.Time) uint64 {
	var evicted uint64

	// 1. Blob assembly TTL + hard cap eviction
	m.blobMu.Lock()
	for k, asm := range m.assemblies {
		ttl := m.incompleteTTL
		if asm.completed {
			ttl = m.completedTTL
		}
		if now.Sub(asm.updatedAt) >= ttl {
			delete(m.assemblies, k)
			evicted++
		}
	}
	for len(m.assemblies) > m.maxAssemblies {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, asm := range m.assemblies {
			if first || asm.updatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = asm.updatedAt
				first = false
			}
		}
		if oldestKey != "" {
			delete(m.assemblies, oldestKey)
			evicted++
		} else {
			break
		}
	}
	m.blobMu.Unlock()

	// 2. Expired locks, compacted tombstones, and historical adapt:hist:* keys
	m.mu.Lock()
	for name, l := range m.locks {
		if !now.Before(l.ExpiresAt) {
			delete(m.locks, name)
			evicted++
		}
	}
	for k, e := range m.kv {
		if e.Deleted && !e.UpdatedAt.IsZero() && now.Sub(e.UpdatedAt) >= m.tombstoneTTL {
			if e.Lamport > m.gcWatermark {
				m.gcWatermark = e.Lamport
			}
			delete(m.kv, k)
			evicted++
		} else if !e.Deleted && len(k) > 11 && k[:11] == "adapt:hist:" && !e.UpdatedAt.IsZero() && now.Sub(e.UpdatedAt) >= m.historyTTL {
			delete(m.kv, k)
			evicted++
		}
	}
	m.mu.Unlock()

	// 3. Stale rate-limit and replay entries
	m.aeMu.Lock()
	for peer, ts := range m.lastSyncReq {
		if now.Sub(ts) > time.Minute {
			delete(m.lastSyncReq, peer)
		}
	}
	for peer, ts := range m.lastSyncResp {
		if now.Sub(ts) > time.Minute {
			delete(m.lastSyncResp, peer)
		}
	}
	for peer, rw := range m.peerReplays {
		if now.Sub(rw.seenAt) > 10*time.Minute {
			delete(m.peerReplays, peer)
		}
	}
	m.aeMu.Unlock()

	if evicted > 0 {
		m.evictedCnt.Add(evicted)
	}
	return evicted
}

func keyBucket(key string) uint8 {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return uint8(h & (KVMeshBuckets - 1))
}

// computeBucketDigests computes unkeyed SHA-256-derived hierarchical digests and reads
// lamport + gcWatermark atomically under a single RLock (never reusing the auth key as a digest oracle).
func (m *KVMesh) computeBucketDigests() (root uint64, buckets [KVMeshBuckets]uint32, liveCount uint32, lamport uint64, gcWatermark uint64) {
	var perBucket [KVMeshBuckets][]string
	m.mu.RLock()
	for k, e := range m.kv {
		if !e.Deleted {
			b := keyBucket(k)
			perBucket[b] = append(perBucket[b], k)
			liveCount++
		}
	}
	lamport = m.lamport
	gcWatermark = m.gcWatermark
	for b := 0; b < KVMeshBuckets; b++ {
		if len(perBucket[b]) == 0 {
			buckets[b] = 0
			continue
		}
		sort.Strings(perBucket[b])
		h := sha256.New()
		var hdr [12]byte
		for _, k := range perBucket[b] {
			e := m.kv[k]
			binary.BigEndian.PutUint16(hdr[0:2], uint16(len(k)))
			binary.BigEndian.PutUint16(hdr[2:4], uint16(len(e.Value)))
			binary.BigEndian.PutUint64(hdr[4:12], e.Lamport)
			_, _ = h.Write(hdr[:])
			_, _ = h.Write([]byte(k))
			_, _ = h.Write(e.Value)
		}
		sum := h.Sum(nil)
		buckets[b] = binary.BigEndian.Uint32(sum[:4])
	}
	m.mu.RUnlock()

	var rootBuf [KVMeshBuckets * 4]byte
	for b := 0; b < KVMeshBuckets; b++ {
		binary.BigEndian.PutUint32(rootBuf[b*4:b*4+4], buckets[b])
	}
	rsum := sha256.Sum256(rootBuf[:])
	root = binary.BigEndian.Uint64(rsum[:8])
	return root, buckets, liveCount, lamport, gcWatermark
}

func (m *KVMesh) buildDigestPayload() (root uint64, buckets [KVMeshBuckets]uint32, lamport uint64, gcWatermark uint64, val []byte) {
	root, buckets, _, lamport, gcWatermark = m.computeBucketDigests()
	var bval [KVMeshBuckets*4 + 8]byte
	for b := 0; b < KVMeshBuckets; b++ {
		binary.BigEndian.PutUint32(bval[b*4:b*4+4], buckets[b])
	}
	binary.BigEndian.PutUint64(bval[KVMeshBuckets*4:KVMeshBuckets*4+8], gcWatermark)
	return root, buckets, lamport, gcWatermark, bval[:]
}

// TriggerGossip broadcasts a signed hierarchical digest (64-bit root + 16 x 32-bit bucket digests
// + 64-bit Lamport GC watermark) so peers repair divergent buckets and fence stale partitioned nodes.
func (m *KVMesh) TriggerGossip() {
	if m.conn == nil || len(m.peers) == 0 {
		return
	}
	root, _, lamport, _, bval := m.buildDigestPayload()
	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpDigest,
		MsgID:     m.msgSeq.Add(1),
		LamportTS: lamport,
		Token:     root,
		OriginID:  m.nodeID,
		Val:       bval,
	})
}

// ListenAddr returns the bound UDP address of the sync socket, if open.
func (m *KVMesh) ListenAddr() string {
	if m.conn == nil {
		return ""
	}
	return m.conn.LocalAddr().String()
}

// Close shuts down the sync UDP loop and background goroutines cleanly.
func (m *KVMesh) Close() error {
	var err error
	m.stopOnce.Do(func() {
		close(m.done)
		if m.conn != nil {
			err = m.conn.Close()
		}
		m.wg.Wait()
	})
	return err
}

// RotateAuthKey updates the active 128-bit SipHash-2-4 key on a live SYNK mesh.
// When keepPrev is true and the key changed, incoming packets signed with the previous
// key continue to be accepted while all outbound packets are signed with the new key.
func (m *KVMesh) RotateAuthKey(newK0, newK1 uint64, keepPrev bool) error {
	if newK0 == 0 && newK1 == 0 {
		return wire.ErrZeroAuthKey
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	if keepPrev {
		if m.k0 != newK0 || m.k1 != newK1 {
			m.prevK0, m.prevK1 = m.k0, m.k1
		}
	} else {
		m.prevK0, m.prevK1 = 0, 0
	}
	m.k0, m.k1 = newK0, newK1
	return nil
}

func (m *KVMesh) authKeys() (k0, k1, prevK0, prevK1 uint64) {
	m.keyMu.RLock()
	k0, k1, prevK0, prevK1 = m.k0, m.k1, m.prevK0, m.prevK1
	m.keyMu.RUnlock()
	return k0, k1, prevK0, prevK1
}

func (m *KVMesh) sendTo(dst *net.UDPAddr, msg wire.KVSyncMsg) error {
	if m.conn == nil || dst == nil {
		return nil
	}
	k0, k1, _, _ := m.authKeys()
	raw, err := msg.MarshalSigned(k0, k1)
	if err != nil {
		return err
	}
	_, err = m.conn.WriteToUDP(raw, dst)
	if err == nil {
		m.sentCnt.Add(1)
	}
	return err
}

func (m *KVMesh) broadcast(msg wire.KVSyncMsg) {
	if m.conn == nil || len(m.peers) == 0 {
		return
	}
	k0, k1, _, _ := m.authKeys()
	raw, err := msg.MarshalSigned(k0, k1)
	if err != nil {
		return
	}
	for _, p := range m.peers {
		if _, werr := m.conn.WriteToUDP(raw, p.udp); werr == nil {
			m.sentCnt.Add(1)
		}
	}
}

func (m *KVMesh) recvLoop() {
	buf := make([]byte, 512)
	for {
		n, raddr, err := m.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-m.done:
				return
			default:
				time.Sleep(5 * time.Millisecond)
				continue
			}
		}
		if len(m.peerIPs) > 0 && raddr != nil {
			if _, allowed := m.peerIPs[raddr.IP.String()]; !allowed {
				m.authRej.Add(1)
				continue
			}
		}
		k0, k1, prevK0, prevK1 := m.authKeys()
		msg, err := wire.UnmarshalKVSyncVerified(buf[:n], k0, k1)
		if err != nil && (prevK0 != 0 || prevK1 != 0) {
			msg, err = wire.UnmarshalKVSyncVerified(buf[:n], prevK0, prevK1)
		}
		if err != nil {
			m.authRej.Add(1)
			continue
		}
		if msg.OriginID == m.nodeID {
			continue
		}
		m.handleMsg(msg, raddr)
	}
}

func (m *KVMesh) checkPeerReplay(origin string, msgID uint32, now time.Time) bool {
	if msgID == 0 || origin == "" {
		return true
	}
	m.aeMu.Lock()
	defer m.aeMu.Unlock()
	rw := m.peerReplays[origin]
	if rw == nil {
		if len(m.peerReplays) >= 256 {
			// Evict oldest peer replay tracker to bound memory.
			var oldK string
			var oldT time.Time
			for k, v := range m.peerReplays {
				if oldK == "" || v.seenAt.Before(oldT) {
					oldK, oldT = k, v.seenAt
				}
			}
			delete(m.peerReplays, oldK)
		}
		rw = &peerMsgReplay{}
		m.peerReplays[origin] = rw
	}
	return rw.accept(msgID, now)
}

func (m *KVMesh) handleMsg(msg wire.KVSyncMsg, raddr *net.UDPAddr) {
	now := time.Now()
	if msg.LamportTS >= maxLamportSafe {
		m.authRej.Add(1)
		return
	}
	// Anti-replay check for non-idempotent state-mutating opcodes.
	// Note: SyncReq is idempotent and protected by responder-side rate limiting; Put/Del are LWW-fenced by LamportTS.
	switch msg.Op {
	case wire.KVSyncOpFullSnapshot, wire.KVSyncOpLockReq, wire.KVSyncOpLockRelease, wire.KVSyncOpBlobChunk:
		if !m.checkPeerReplay(msg.OriginID, msg.MsgID, now) {
			m.authRej.Add(1)
			return
		}
	}

	switch msg.Op {
	case wire.KVSyncOpPut:
		if !m.applyRemoteKVFenced(string(msg.Key), msg.Val, msg.LamportTS, msg.OriginID, false, false) {
			// Stale pre-GC write from a long-partitioned peer: send our GC watermark digest so it resets cleanly
			root, _, lamport, _, bval := m.buildDigestPayload()
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        wire.KVSyncOpDigest,
				MsgID:     m.msgSeq.Add(1),
				LamportTS: lamport,
				Token:     root,
				OriginID:  m.nodeID,
				Val:       bval,
			})
		}

	case wire.KVSyncOpDel:
		if !m.applyRemoteKVFenced(string(msg.Key), nil, msg.LamportTS, msg.OriginID, true, false) {
			root, _, lamport, _, bval := m.buildDigestPayload()
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        wire.KVSyncOpDigest,
				MsgID:     m.msgSeq.Add(1),
				LamportTS: lamport,
				Token:     root,
				OriginID:  m.nodeID,
				Val:       bval,
			})
		}

	case wire.KVSyncOpFullSnapshot:
		if msg.Token >= maxLamportSafe {
			m.authRej.Add(1)
			return
		}
		m.mu.Lock()
		if msg.Token > m.gcWatermark {
			m.gcWatermark = msg.Token
		}
		m.mu.Unlock()
		m.applyRemoteKVFenced(string(msg.Key), msg.Val, msg.LamportTS, msg.OriginID, false, true)

	case wire.KVSyncOpLockReq:
		lockName := string(msg.Key)
		if lockName == "" || msg.Token == 0 {
			return
		}
		ttl := time.Duration(msg.TTLMS) * time.Millisecond
		if ttl <= 0 {
			ttl = 5 * time.Second
		}
		if ttl > maxLockTTL {
			ttl = maxLockTTL
		}
		m.mu.Lock()
		if msg.LamportTS >= m.lamport {
			m.lamport = msg.LamportTS + 1
		}
		cur, exists := m.locks[lockName]
		active := exists && cur.Holder != "" && now.Before(cur.ExpiresAt)
		highTok := m.lockHighToken[lockName]

		// Determine if this request can acquire the lock without breaking mutual exclusion.
		canGrant := false
		if !active {
			// Require strictly increasing fencing token across expirations to defeat replayed LockReqs.
			if msg.Token > highTok {
				canGrant = true
			}
		} else if cur.Holder == msg.OriginID && msg.Token >= cur.Token {
			canGrant = true
		} else if cur.Pending && (msg.Token > cur.Token || (msg.Token == cur.Token && msg.OriginID > cur.Holder)) {
			// Deterministic tie-breaker when two nodes concurrently reserve the same lock.
			canGrant = true
		}

		if canGrant && (exists || len(m.locks) < m.maxLocks) {
			m.locks[lockName] = lockEntry{
				Holder:    msg.OriginID,
				Token:     msg.Token,
				ExpiresAt: now.Add(ttl),
				Pending:   false,
			}
			if msg.Token > highTok {
				m.lockHighToken[lockName] = msg.Token
			}
			if msg.Token > m.lastToken {
				m.lastToken = msg.Token
			}
			m.mu.Unlock()
			m.appCnt.Add(1)
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        wire.KVSyncOpLockGrant,
				MsgID:     msg.MsgID,
				TTLMS:     uint32(ttl.Milliseconds()),
				LamportTS: msg.LamportTS,
				Token:     msg.Token,
				OriginID:  m.nodeID,
				Key:       msg.Key,
			})
		} else {
			rem := remainingMS(cur.ExpiresAt)
			holder := cur.Holder
			tok := cur.Token
			if !active {
				tok = highTok
			}
			m.mu.Unlock()
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        wire.KVSyncOpLockDeny,
				MsgID:     msg.MsgID,
				TTLMS:     rem,
				LamportTS: msg.LamportTS,
				Token:     tok,
				OriginID:  holder,
				Key:       msg.Key,
			})
		}

	case wire.KVSyncOpLockGrant:
		m.deliverVote(msg.MsgID, lockVote{
			granted: true,
			holder:  msg.OriginID,
			token:   msg.Token,
		})

	case wire.KVSyncOpLockDeny:
		m.deliverVote(msg.MsgID, lockVote{
			granted:     false,
			holder:      msg.OriginID,
			token:       msg.Token,
			remainingMS: msg.TTLMS,
		})

	case wire.KVSyncOpLockRelease:
		lockName := string(msg.Key)
		if msg.Token == 0 {
			m.authRej.Add(1)
			return
		}
		m.mu.Lock()
		if msg.LamportTS >= m.lamport {
			m.lamport = msg.LamportTS + 1
		}
		if cur, ok := m.locks[lockName]; ok && cur.Holder == msg.OriginID && cur.Token <= msg.Token {
			delete(m.locks, lockName)
			m.appCnt.Add(1)
		}
		m.mu.Unlock()

	case wire.KVSyncOpDigest:
		localRoot, localBuckets, _, lamport, _ := m.computeBucketDigests()
		var remoteWatermark uint64
		if len(msg.Val) >= KVMeshBuckets*4+8 {
			remoteWatermark = binary.BigEndian.Uint64(msg.Val[KVMeshBuckets*4 : KVMeshBuckets*4+8])
		}
		if remoteWatermark >= maxLamportSafe {
			m.authRej.Add(1)
			return
		}

		// GC-watermark fence: whenever remoteWatermark advances past our gcWatermark,
		// purge ONLY pre-watermark entries (e.Lamport <= remoteWatermark) while preserving
		// any higher-Lamport local writes, then request an authoritative live snapshot.
		needFullReset := false
		if remoteWatermark > 0 {
			m.mu.Lock()
			if remoteWatermark > m.gcWatermark {
				for k, e := range m.kv {
					if e.Lamport <= remoteWatermark {
						delete(m.kv, k)
					}
				}
				m.gcWatermark = remoteWatermark
				if m.lamport < remoteWatermark {
					m.lamport = remoteWatermark
				}
				lamport = m.lamport
				needFullReset = true
			}
			m.mu.Unlock()
		}

		if needFullReset {
			m.watermarkResets.Add(1)
			m.aeMu.Lock()
			if len(m.lastSyncReq) < 256 {
				m.lastSyncReq[msg.OriginID] = now
			}
			m.aeMu.Unlock()
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        wire.KVSyncOpSyncReq,
				MsgID:     m.msgSeq.Add(1),
				LamportTS: lamport,
				Token:     0xFFFF,
				OriginID:  m.nodeID,
				Val:       []byte{1}, // 1 = full live snapshot replace
			})
			return
		}

		if msg.Token != localRoot {
			var diffMask uint16
			if len(msg.Val) >= KVMeshBuckets*4 {
				for b := 0; b < KVMeshBuckets; b++ {
					remoteB := binary.BigEndian.Uint32(msg.Val[b*4 : b*4+4])
					if remoteB != localBuckets[b] {
						diffMask |= 1 << uint(b)
					}
				}
			}
			if diffMask == 0 {
				diffMask = 0xFFFF
			}
			m.aeMu.Lock()
			last := m.lastSyncReq[msg.OriginID]
			allow := time.Since(last) >= 60*time.Millisecond
			if allow && (len(m.lastSyncReq) < 256 || !last.IsZero()) {
				m.lastSyncReq[msg.OriginID] = now
			}
			m.aeMu.Unlock()
			if allow {
				_ = m.sendTo(raddr, wire.KVSyncMsg{
					Op:        wire.KVSyncOpSyncReq,
					MsgID:     m.msgSeq.Add(1),
					LamportTS: lamport,
					Token:     uint64(diffMask),
					OriginID:  m.nodeID,
				})
			}
		}

	case wire.KVSyncOpSyncReq:
		// Responder-side rate limit prevents UDP amplification via repeated SyncReq.
		m.aeMu.Lock()
		lastR := m.lastSyncResp[msg.OriginID]
		if !lastR.IsZero() && now.Sub(lastR) < syncRespMinInterval {
			m.aeMu.Unlock()
			return
		}
		if len(m.lastSyncResp) < 256 || !lastR.IsZero() {
			m.lastSyncResp[msg.OriginID] = now
		}
		m.aeMu.Unlock()

		fullSnap := len(msg.Val) >= 1 && msg.Val[0] == 1
		diffMask := uint16(msg.Token)
		if diffMask == 0 || fullSnap {
			diffMask = 0xFFFF
		}
		m.mu.RLock()
		curWM := m.gcWatermark
		snapshot := make(map[string]kvEntry)
		for k, e := range m.kv {
			if fullSnap && e.Deleted {
				continue // full snapshot replace sends only authoritative live entries
			}
			if (diffMask & (1 << keyBucket(k))) != 0 {
				snapshot[k] = kvEntry{
					Value:     append([]byte(nil), e.Value...),
					Lamport:   e.Lamport,
					Origin:    e.Origin,
					Deleted:   e.Deleted,
					UpdatedAt: e.UpdatedAt,
				}
			}
		}
		m.mu.RUnlock()
		for k, e := range snapshot {
			op := wire.KVSyncOpPut
			tok := uint64(0)
			if e.Deleted {
				op = wire.KVSyncOpDel
			} else if fullSnap || e.Lamport <= curWM {
				op = wire.KVSyncOpFullSnapshot
				tok = curWM
			}
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        op,
				MsgID:     m.msgSeq.Add(1),
				LamportTS: e.Lamport,
				Token:     tok,
				OriginID:  e.Origin,
				Key:       []byte(k),
				Val:       e.Value,
			})
		}
		if len(snapshot) > 0 {
			m.aeRepairs.Add(1)
			m.keysRep.Add(uint64(len(snapshot)))
		}

	case wire.KVSyncOpBlobChunk:
		ch, err := wire.DecodeBlobChunk(msg.Val)
		if err != nil {
			m.authRej.Add(1)
			return
		}
		blobName := string(msg.Key)
		akey := fmt.Sprintf("%s|%s|%016x", msg.OriginID, blobName, ch.HashPrefix)

		m.blobMu.Lock()
		asm, ok := m.assemblies[akey]
		if !ok {
			// Enforce maxAssemblies cap immediately on insertion (blocks OOM flood inside Sweep window).
			for len(m.assemblies) >= m.maxAssemblies && m.maxAssemblies > 0 {
				var oldK string
				var oldT time.Time
				for k, v := range m.assemblies {
					if oldK == "" || v.updatedAt.Before(oldT) {
						oldK, oldT = k, v.updatedAt
					}
				}
				if oldK == "" {
					break
				}
				delete(m.assemblies, oldK)
				m.evictedCnt.Add(1)
			}
			asm = &blobAssembly{
				kind:        ch.Kind,
				modelID:     ch.ModelID,
				totalChunks: ch.TotalChunks,
				hashPrefix:  ch.HashPrefix,
				chunks:      make(map[uint16][]byte), // lazy allocation (no pre-alloc on TotalChunks)
			}
			m.assemblies[akey] = asm
		} else if asm.kind != ch.Kind || asm.modelID != ch.ModelID || asm.totalChunks != ch.TotalChunks {
			m.blobMu.Unlock()
			m.authRej.Add(1)
			return
		}
		asm.updatedAt = now
		if !asm.completed {
			if _, exists := asm.chunks[ch.ChunkIdx]; !exists {
				asm.chunks[ch.ChunkIdx] = ch.Data
			}
		}
		alreadyDone := asm.completed
		ready := !alreadyDone && len(asm.chunks) == int(asm.totalChunks)
		var assembled []byte
		if ready {
			for i := uint16(0); i < asm.totalChunks; i++ {
				assembled = append(assembled, asm.chunks[i]...)
			}
			sum := sha256.Sum256(assembled)
			if binary.BigEndian.Uint64(sum[:8]) != asm.hashPrefix {
				delete(m.assemblies, akey)
				ready = false
			}
		}
		handler := m.blobHandler
		m.blobMu.Unlock()

		if ready {
			if handler != nil {
				if herr := handler(blobName, ch.Kind, ch.ModelID, assembled); herr != nil {
					// Do not mark completed or send BlobAck if handler failed.
					m.blobMu.Lock()
					delete(m.assemblies, akey)
					m.blobMu.Unlock()
					return
				}
			}
			m.blobMu.Lock()
			if cur, exists := m.assemblies[akey]; exists {
				cur.completed = true
				cur.chunks = nil // free reassembly memory only after handler succeeds
			}
			m.blobMu.Unlock()
			m.blobsRecv.Add(1)
			m.appCnt.Add(1)
		}
		if ready || alreadyDone {
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:       wire.KVSyncOpBlobAck,
				MsgID:    msg.MsgID,
				Token:    ch.HashPrefix,
				OriginID: m.nodeID,
				Key:      msg.Key,
			})
		}

	case wire.KVSyncOpBlobAck:
		m.blobMu.Lock()
		waiters := append([]chan string(nil), m.blobAcks[msg.Token]...)
		m.blobMu.Unlock()
		for _, ch := range waiters {
			select {
			case ch <- msg.OriginID:
			default:
			}
		}
	}
}

func (m *KVMesh) deliverVote(msgID uint32, v lockVote) {
	m.voteMu.Lock()
	ch := m.votes[msgID]
	m.voteMu.Unlock()
	if ch != nil {
		select {
		case ch <- v:
		default:
		}
	}
}

func (m *KVMesh) applyRemoteKV(key string, val []byte, ts uint64, origin string, deleted bool) {
	m.applyRemoteKVFenced(key, val, ts, origin, deleted, true)
}

func (m *KVMesh) applyRemoteKVFenced(key string, val []byte, ts uint64, origin string, deleted, bypassWatermark bool) bool {
	if len(key) == 0 || len(key) > wire.KVSyncMaxKey || len(val) > wire.KVSyncMaxVal || ts >= maxLamportSafe {
		return false
	}
	m.mu.Lock()
	if !bypassWatermark && m.gcWatermark > 0 && ts <= m.gcWatermark {
		m.mu.Unlock()
		m.staleRej.Add(1)
		return false
	}
	if ts >= m.lamport {
		m.lamport = ts + 1
	}
	cur, ok := m.kv[key]
	if !ok && len(m.kv) >= m.maxKVEntries && m.maxKVEntries > 0 {
		m.mu.Unlock()
		return false
	}
	if !ok || ts > cur.Lamport || (ts == cur.Lamport && origin > cur.Origin) {
		m.kv[key] = kvEntry{
			Value:     append([]byte(nil), val...),
			Lamport:   ts,
			Origin:    origin,
			Deleted:   deleted,
			UpdatedAt: time.Now(),
		}
		m.appCnt.Add(1)
	}
	m.mu.Unlock()
	return true
}

// Put writes a key-value entry locally with a monotonic Lamport timestamp and
// asynchronously replicates the signed binary SYNK frame to all swarm peers.
// Returns 0 if key/value exceed wire limits or the KV map is at capacity.
func (m *KVMesh) Put(key string, val []byte) uint64 {
	if len(key) == 0 || len(key) > wire.KVSyncMaxKey || len(val) > wire.KVSyncMaxVal {
		return 0
	}
	m.mu.Lock()
	if _, exists := m.kv[key]; !exists && len(m.kv) >= m.maxKVEntries && m.maxKVEntries > 0 {
		m.mu.Unlock()
		return 0
	}
	m.lamport++
	ts := m.lamport
	m.kv[key] = kvEntry{
		Value:     append([]byte(nil), val...),
		Lamport:   ts,
		Origin:    m.nodeID,
		Deleted:   false,
		UpdatedAt: time.Now(),
	}
	m.mu.Unlock()

	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpPut,
		MsgID:     m.msgSeq.Add(1),
		LamportTS: ts,
		OriginID:  m.nodeID,
		Key:       []byte(key),
		Val:       val,
	})
	return ts
}

// Delete records a LWW tombstone for key and replicates it across all swarm peers.
func (m *KVMesh) Delete(key string) uint64 {
	if len(key) == 0 || len(key) > wire.KVSyncMaxKey {
		return 0
	}
	m.mu.Lock()
	m.lamport++
	ts := m.lamport
	m.kv[key] = kvEntry{
		Lamport:   ts,
		Origin:    m.nodeID,
		Deleted:   true,
		UpdatedAt: time.Now(),
	}
	m.mu.Unlock()

	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpDel,
		MsgID:     m.msgSeq.Add(1),
		LamportTS: ts,
		OriginID:  m.nodeID,
		Key:       []byte(key),
	})
	return ts
}

// Get returns the live value for key if present and not tombstoned.
func (m *KVMesh) Get(key string) ([]byte, uint64, string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.kv[key]
	if !ok || e.Deleted {
		return nil, 0, "", false
	}
	return append([]byte(nil), e.Value...), e.Lamport, e.Origin, true
}

// AcquireLock runs a signed binary quorum lease protocol across the swarm mesh.
// Records a tentative local reservation before broadcasting to prevent concurrent split-brain,
// deduplicates votes by peer ID, and enforces strictly monotonic fencing tokens.
func (m *KVMesh) AcquireLock(ctx context.Context, name string, ttl time.Duration) LockDecision {
	if len(name) == 0 || len(name) > wire.KVSyncMaxKey {
		return LockDecision{LockName: name}
	}
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	if ttl > maxLockTTL {
		ttl = maxLockTTL
	}
	ttlMS := uint32(ttl.Milliseconds())
	now := time.Now()

	m.mu.Lock()
	if cur, ok := m.locks[name]; ok && cur.Holder != "" && now.Before(cur.ExpiresAt) && cur.Holder != m.nodeID {
		rem := remainingMS(cur.ExpiresAt)
		dec := LockDecision{
			LockName:    name,
			Acquired:    false,
			Held:        true,
			Holder:      cur.Holder,
			Token:       cur.Token,
			RemainingMS: rem,
		}
		m.mu.Unlock()
		return dec
	}
	if _, exists := m.locks[name]; !exists && len(m.locks) >= m.maxLocks && m.maxLocks > 0 {
		m.mu.Unlock()
		return LockDecision{LockName: name}
	}
	m.lamport++
	ts := m.lamport
	token := m.lastToken + 1
	if ts > token {
		token = ts
	}
	if ht := m.lockHighToken[name]; ht >= token {
		token = ht + 1
	}
	m.lastToken = token
	m.lockHighToken[name] = token

	if len(m.peers) == 0 || m.conn == nil {
		m.locks[name] = lockEntry{
			Holder:    m.nodeID,
			Token:     token,
			ExpiresAt: now.Add(ttl),
			Pending:   false,
		}
		m.mu.Unlock()
		return LockDecision{
			LockName:    name,
			Acquired:    true,
			Held:        true,
			Holder:      m.nodeID,
			Token:       token,
			RemainingMS: ttlMS,
		}
	}

	// Reserve tentatively before unlocking so concurrent peer LockReqs cannot double-grant.
	m.locks[name] = lockEntry{
		Holder:    m.nodeID,
		Token:     token,
		ExpiresAt: now.Add(ttl),
		Pending:   true,
	}
	m.mu.Unlock()

	msgID := m.msgSeq.Add(1)
	voteCh := make(chan lockVote, len(m.peers)*2)
	m.voteMu.Lock()
	m.votes[msgID] = voteCh
	m.voteMu.Unlock()
	defer func() {
		m.voteMu.Lock()
		delete(m.votes, msgID)
		m.voteMu.Unlock()
	}()

	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpLockReq,
		MsgID:     msgID,
		TTLMS:     ttlMS,
		LamportTS: ts,
		Token:     token,
		OriginID:  m.nodeID,
		Key:       []byte(name),
	})

	totalNodes := len(m.peers) + 1
	quorum := totalNodes/2 + 1
	grants := 1 // self vote
	seenVoters := make(map[string]struct{}, len(m.peers))
	var denied lockVote
	hasDeny := false

	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()

	for grants < quorum && len(seenVoters) < len(m.peers) {
		select {
		case v := <-voteCh:
			if v.holder == "" || v.holder == m.nodeID {
				continue
			}
			if _, dup := seenVoters[v.holder]; dup {
				continue
			}
			seenVoters[v.holder] = struct{}{}
			if v.granted {
				grants++
			} else if !hasDeny {
				hasDeny = true
				denied = v
			}
		case <-timer.C:
			goto doneVotes
		case <-ctx.Done():
			goto doneVotes
		}
	}
doneVotes:

	if grants >= quorum && !hasDeny {
		m.mu.Lock()
		cur, ok := m.locks[name]
		// Confirm our tentative reservation was not superseded by a higher-priority peer tie-break.
		if ok && cur.Holder == m.nodeID && cur.Token == token {
			m.locks[name] = lockEntry{
				Holder:    m.nodeID,
				Token:     token,
				ExpiresAt: time.Now().Add(ttl),
				Pending:   false,
			}
			m.mu.Unlock()
			return LockDecision{
				LockName:    name,
				Acquired:    true,
				Held:        true,
				Holder:      m.nodeID,
				Token:       token,
				RemainingMS: ttlMS,
			}
		}
		if ok && cur.Holder != m.nodeID && time.Now().Before(cur.ExpiresAt) {
			hasDeny = true
			denied = lockVote{
				holder:      cur.Holder,
				token:       cur.Token,
				remainingMS: remainingMS(cur.ExpiresAt),
			}
		}
		m.mu.Unlock()
	}

	// Roll back tentative local reservation (if still ours) and any partial peer grant.
	m.mu.Lock()
	if cur, ok := m.locks[name]; ok && cur.Holder == m.nodeID && cur.Token == token {
		delete(m.locks, name)
	}
	m.lamport++
	relTS := m.lamport
	m.mu.Unlock()

	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpLockRelease,
		MsgID:     m.msgSeq.Add(1),
		LamportTS: relTS,
		Token:     token,
		OriginID:  m.nodeID,
		Key:       []byte(name),
	})
	return LockDecision{
		LockName:    name,
		Acquired:    false,
		Held:        hasDeny,
		Holder:      denied.holder,
		Token:       denied.token,
		RemainingMS: denied.remainingMS,
	}
}

// ReleaseLock releases a held distributed lock if holder and exact non-zero fencing token match.
func (m *KVMesh) ReleaseLock(name string, token uint64) (bool, LockDecision) {
	now := time.Now()
	m.mu.Lock()
	cur, ok := m.locks[name]
	if !ok || !now.Before(cur.ExpiresAt) {
		delete(m.locks, name)
		m.mu.Unlock()
		return false, LockDecision{LockName: name, Held: false}
	}
	if token == 0 || cur.Holder != m.nodeID || cur.Token != token {
		dec := LockDecision{
			LockName:    name,
			Held:        true,
			Holder:      cur.Holder,
			Token:       cur.Token,
			RemainingMS: remainingMS(cur.ExpiresAt),
		}
		m.mu.Unlock()
		return false, dec
	}
	m.lamport++
	ts := m.lamport
	tok := cur.Token
	delete(m.locks, name)
	m.mu.Unlock()

	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpLockRelease,
		MsgID:     m.msgSeq.Add(1),
		LamportTS: ts,
		Token:     tok,
		OriginID:  m.nodeID,
		Key:       []byte(name),
	})
	return true, LockDecision{LockName: name, Held: false, Token: tok}
}

// LockStatus inspects the current active lease state for name.
func (m *KVMesh) LockStatus(name string) LockDecision {
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	cur, ok := m.locks[name]
	if !ok || cur.Holder == "" || cur.Pending || !now.Before(cur.ExpiresAt) {
		return LockDecision{LockName: name, Held: false}
	}
	return LockDecision{
		LockName:    name,
		Held:        true,
		Holder:      cur.Holder,
		Token:       cur.Token,
		RemainingMS: remainingMS(cur.ExpiresAt),
	}
}

// Stats computes live replication telemetry and a deterministic 64-bit SHA-256 hierarchical
// root digest across all 16 buckets so convergence can be verified bit-for-bit.
func (m *KVMesh) Stats() KVMeshStats {
	now := time.Now()
	root, _, liveCount, lamport, gcWM := m.computeBucketDigests()

	m.mu.RLock()
	var activeLocks uint32
	for _, l := range m.locks {
		if l.Holder != "" && !l.Pending && now.Before(l.ExpiresAt) {
			activeLocks++
		}
	}
	m.mu.RUnlock()

	m.blobMu.Lock()
	asmCount := uint32(len(m.assemblies))
	m.blobMu.Unlock()

	return KVMeshStats{
		NodeID:             m.nodeID,
		LiveKeys:           liveCount,
		ActiveLocks:        activeLocks,
		LamportTS:          lamport,
		StateDigest:        root,
		SyncSent:           m.sentCnt.Load(),
		SyncApplied:        m.appCnt.Load(),
		AuthRejected:       m.authRej.Load(),
		AntiEntropyRepairs: m.aeRepairs.Load(),
		KeysRepaired:       m.keysRep.Load(),
		BlobsReceived:      m.blobsRecv.Load(),
		AssembliesTracked:  asmCount,
		EvictedEntries:     m.evictedCnt.Load(),
		GCWatermark:        gcWM,
		WatermarkResets:    m.watermarkResets.Load(),
		StaleRejected:      m.staleRej.Load(),
		PeerCount:          uint32(len(m.peers)),
	}
}

// SendBlob streams a multi-KB binary blob (sandbox artifact or 2,928-byte v2_model) to all peers
// as SipHash-2-4 signed chunks with SHA-256 verification and automatic retry rounds.
func (m *KVMesh) SendBlob(ctx context.Context, name string, kind, modelID uint8, data []byte) (ackedPeers int, hashHex string, chunks int, err error) {
	if len(data) == 0 || len(data) > 65536 {
		return 0, "", 0, fmt.Errorf("blob size %d out of range [1..65536]", len(data))
	}
	sum := sha256.Sum256(data)
	hashPrefix := binary.BigEndian.Uint64(sum[:8])
	hashHex = fmt.Sprintf("%016x", hashPrefix)

	totalChunks := (len(data) + wire.BlobChunkMaxData - 1) / wire.BlobChunkMaxData
	if len(m.peers) == 0 || m.conn == nil {
		return 0, hashHex, totalChunks, nil
	}

	ackCh := make(chan string, len(m.peers)*4)
	m.blobMu.Lock()
	m.blobAcks[hashPrefix] = append(m.blobAcks[hashPrefix], ackCh)
	m.blobMu.Unlock()
	defer func() {
		m.blobMu.Lock()
		list := m.blobAcks[hashPrefix]
		for i, c := range list {
			if c == ackCh {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(m.blobAcks, hashPrefix)
		} else {
			m.blobAcks[hashPrefix] = list
		}
		m.blobMu.Unlock()
	}()

	acked := make(map[string]bool, len(m.peers))
	for attempt := 0; attempt < 5 && len(acked) < len(m.peers); attempt++ {
		for _, p := range m.peers {
			if acked[p.ID] {
				continue
			}
			for ci := 0; ci < totalChunks; ci++ {
				start := ci * wire.BlobChunkMaxData
				end := start + wire.BlobChunkMaxData
				if end > len(data) {
					end = len(data)
				}
				val, eerr := wire.EncodeBlobChunk(wire.BlobChunkPayload{
					Kind:        kind,
					ModelID:     modelID,
					ChunkIdx:    uint16(ci),
					TotalChunks: uint16(totalChunks),
					HashPrefix:  hashPrefix,
					Data:        data[start:end],
				})
				if eerr != nil {
					return len(acked), hashHex, totalChunks, eerr
				}
				_ = m.sendTo(p.udp, wire.KVSyncMsg{
					Op:       wire.KVSyncOpBlobChunk,
					MsgID:    m.msgSeq.Add(1),
					Token:    hashPrefix,
					OriginID: m.nodeID,
					Key:      []byte(name),
					Val:      val,
				})
			}
		}

		wait := time.NewTimer(80 * time.Millisecond)
	drain:
		for len(acked) < len(m.peers) {
			select {
			case pid := <-ackCh:
				acked[pid] = true
			case <-wait.C:
				break drain
			case <-ctx.Done():
				wait.Stop()
				return len(acked), hashHex, totalChunks, ctx.Err()
			}
		}
		wait.Stop()
	}

	return len(acked), hashHex, totalChunks, nil
}
