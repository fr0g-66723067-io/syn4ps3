package swarm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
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

type kvEntry struct {
	Value   []byte
	Lamport uint64
	Origin  string
	Deleted bool
}

type lockEntry struct {
	Holder    string
	Token     uint64
	ExpiresAt time.Time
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

// KVMeshStats summarizes live peer-to-peer binary replication, anti-entropy & blob telemetry.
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
	BlobsReceived      uint64 `json:"blobs_received"`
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
	nodeID string
	k0, k1 uint64
	peers  []PeerSyncEndpoint
	conn   *net.UDPConn

	msgSeq     atomic.Uint32
	sentCnt    atomic.Uint64
	appCnt     atomic.Uint64
	authRej    atomic.Uint64
	aeRepairs  atomic.Uint64
	blobsRecv  atomic.Uint64

	mu        sync.RWMutex
	lamport   uint64
	lastToken uint64
	kv        map[string]kvEntry
	locks     map[string]lockEntry

	voteMu sync.Mutex
	votes  map[uint32]chan lockVote

	aeMu        sync.Mutex
	lastSyncReq map[string]time.Time

	blobMu      sync.Mutex
	assemblies  map[string]*blobAssembly
	blobAcks    map[uint64]chan string
	blobHandler BlobReceiveHandler

	stopOnce sync.Once
	done     chan struct{}
}

// NewKVMesh constructs a binary KV/lock replication mesh. If listenAddr is empty,
// the mesh operates in local-only mode without opening a UDP sync socket.
func NewKVMesh(nodeID, listenAddr string, peers []PeerSyncEndpoint, k0, k1 uint64) (*KVMesh, error) {
	resolved := make([]PeerSyncEndpoint, 0, len(peers))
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
		nodeID:      nodeID,
		k0:          k0,
		k1:          k1,
		peers:       resolved,
		conn:        conn,
		kv:          make(map[string]kvEntry),
		locks:       make(map[string]lockEntry),
		votes:       make(map[uint32]chan lockVote),
		lastSyncReq: make(map[string]time.Time),
		assemblies:  make(map[string]*blobAssembly),
		blobAcks:    make(map[uint64]chan string),
		done:        make(chan struct{}),
	}
	if conn != nil {
		go m.recvLoop()
		if len(resolved) > 0 {
			go m.antiEntropyLoop()
		}
	}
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

// TriggerGossip broadcasts a signed 64-bit state digest to all peers to heal any missed updates.
func (m *KVMesh) TriggerGossip() {
	if m.conn == nil || len(m.peers) == 0 {
		return
	}
	st := m.Stats()
	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpDigest,
		MsgID:     m.msgSeq.Add(1),
		LamportTS: st.LamportTS,
		Token:     st.StateDigest,
		OriginID:  m.nodeID,
	})
}

// ListenAddr returns the bound UDP address of the sync socket, if open.
func (m *KVMesh) ListenAddr() string {
	if m.conn == nil {
		return ""
	}
	return m.conn.LocalAddr().String()
}

// Close shuts down the sync UDP loop cleanly.
func (m *KVMesh) Close() error {
	var err error
	m.stopOnce.Do(func() {
		close(m.done)
		if m.conn != nil {
			err = m.conn.Close()
		}
	})
	return err
}

func (m *KVMesh) sendTo(dst *net.UDPAddr, msg wire.KVSyncMsg) error {
	if m.conn == nil || dst == nil {
		return nil
	}
	raw, err := msg.MarshalSigned(m.k0, m.k1)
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
	raw, err := msg.MarshalSigned(m.k0, m.k1)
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
				continue
			}
		}
		msg, err := wire.UnmarshalKVSyncVerified(buf[:n], m.k0, m.k1)
		if err != nil {
			m.authRej.Add(1)
			continue
		}
		m.handleMsg(msg, raddr)
	}
}

func (m *KVMesh) handleMsg(msg wire.KVSyncMsg, raddr *net.UDPAddr) {
	now := time.Now()
	switch msg.Op {
	case wire.KVSyncOpPut:
		m.applyRemoteKV(string(msg.Key), msg.Val, msg.LamportTS, msg.OriginID, false)

	case wire.KVSyncOpDel:
		m.applyRemoteKV(string(msg.Key), nil, msg.LamportTS, msg.OriginID, true)

	case wire.KVSyncOpLockReq:
		lockName := string(msg.Key)
		ttl := time.Duration(msg.TTLMS) * time.Millisecond
		if ttl <= 0 {
			ttl = 5 * time.Second
		}
		m.mu.Lock()
		if msg.LamportTS >= m.lamport {
			m.lamport = msg.LamportTS + 1
		}
		cur, exists := m.locks[lockName]
		active := exists && cur.Holder != "" && now.Before(cur.ExpiresAt)
		if !active || (cur.Holder == msg.OriginID && msg.Token >= cur.Token) {
			m.locks[lockName] = lockEntry{
				Holder:    msg.OriginID,
				Token:     msg.Token,
				ExpiresAt: now.Add(ttl),
			}
			if msg.Token > m.lastToken {
				m.lastToken = msg.Token
			}
			m.mu.Unlock()
			m.appCnt.Add(1)
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        wire.KVSyncOpLockGrant,
				MsgID:     msg.MsgID,
				TTLMS:     msg.TTLMS,
				LamportTS: msg.LamportTS,
				Token:     msg.Token,
				OriginID:  m.nodeID,
				Key:       msg.Key,
			})
		} else {
			rem := uint32(time.Until(cur.ExpiresAt).Milliseconds())
			holder := cur.Holder
			tok := cur.Token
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
		m.mu.Lock()
		if msg.LamportTS >= m.lamport {
			m.lamport = msg.LamportTS + 1
		}
		if cur, ok := m.locks[lockName]; ok && cur.Holder == msg.OriginID && (msg.Token == 0 || cur.Token <= msg.Token) {
			delete(m.locks, lockName)
			m.appCnt.Add(1)
		}
		m.mu.Unlock()

	case wire.KVSyncOpDigest:
		local := m.Stats()
		if msg.Token != local.StateDigest {
			m.aeMu.Lock()
			last := m.lastSyncReq[msg.OriginID]
			allow := time.Since(last) >= 60*time.Millisecond
			if allow {
				m.lastSyncReq[msg.OriginID] = now
			}
			m.aeMu.Unlock()
			if allow {
				_ = m.sendTo(raddr, wire.KVSyncMsg{
					Op:        wire.KVSyncOpSyncReq,
					MsgID:     m.msgSeq.Add(1),
					LamportTS: local.LamportTS,
					Token:     local.StateDigest,
					OriginID:  m.nodeID,
				})
			}
		}

	case wire.KVSyncOpSyncReq:
		// Replay all known LWW entries (live + tombstones) so lagging/rejoined peer heals cleanly
		m.mu.RLock()
		snapshot := make(map[string]kvEntry, len(m.kv))
		for k, e := range m.kv {
			snapshot[k] = kvEntry{
				Value:   append([]byte(nil), e.Value...),
				Lamport: e.Lamport,
				Origin:  e.Origin,
				Deleted: e.Deleted,
			}
		}
		m.mu.RUnlock()
		for k, e := range snapshot {
			op := wire.KVSyncOpPut
			if e.Deleted {
				op = wire.KVSyncOpDel
			}
			_ = m.sendTo(raddr, wire.KVSyncMsg{
				Op:        op,
				MsgID:     m.msgSeq.Add(1),
				LamportTS: e.Lamport,
				OriginID:  e.Origin,
				Key:       []byte(k),
				Val:       e.Value,
			})
		}
		if len(snapshot) > 0 {
			m.aeRepairs.Add(1)
		}

	case wire.KVSyncOpBlobChunk:
		ch, err := wire.DecodeBlobChunk(msg.Val)
		if err != nil || ch.TotalChunks == 0 || ch.ChunkIdx >= ch.TotalChunks {
			return
		}
		blobName := string(msg.Key)
		akey := fmt.Sprintf("%s|%s|%016x", msg.OriginID, blobName, ch.HashPrefix)

		m.blobMu.Lock()
		asm, ok := m.assemblies[akey]
		if !ok {
			asm = &blobAssembly{
				kind:        ch.Kind,
				modelID:     ch.ModelID,
				totalChunks: ch.TotalChunks,
				hashPrefix:  ch.HashPrefix,
				chunks:      make(map[uint16][]byte, ch.TotalChunks),
			}
			m.assemblies[akey] = asm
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
			if binary.BigEndian.Uint64(sum[:8]) == asm.hashPrefix {
				asm.completed = true
				asm.chunks = nil // free reassembly memory
			} else {
				delete(m.assemblies, akey)
				ready = false
			}
		}
		handler := m.blobHandler
		m.blobMu.Unlock()

		if ready {
			if handler != nil {
				if herr := handler(blobName, ch.Kind, ch.ModelID, assembled); herr != nil {
					return
				}
			}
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
		ch := m.blobAcks[msg.Token]
		m.blobMu.Unlock()
		if ch != nil {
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
	m.mu.Lock()
	if ts >= m.lamport {
		m.lamport = ts + 1
	}
	cur, ok := m.kv[key]
	if !ok || ts > cur.Lamport || (ts == cur.Lamport && origin > cur.Origin) {
		m.kv[key] = kvEntry{
			Value:   append([]byte(nil), val...),
			Lamport: ts,
			Origin:  origin,
			Deleted: deleted,
		}
		m.appCnt.Add(1)
	}
	m.mu.Unlock()
}

// Put writes a key-value entry locally with a monotonic Lamport timestamp and
// asynchronously replicates the signed binary SYNK frame to all swarm peers.
func (m *KVMesh) Put(key string, val []byte) uint64 {
	m.mu.Lock()
	m.lamport++
	ts := m.lamport
	m.kv[key] = kvEntry{
		Value:   append([]byte(nil), val...),
		Lamport: ts,
		Origin:  m.nodeID,
		Deleted: false,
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
	m.mu.Lock()
	m.lamport++
	ts := m.lamport
	m.kv[key] = kvEntry{
		Lamport: ts,
		Origin:  m.nodeID,
		Deleted: true,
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
// Returns Acquired=true with a monotonic fencing token iff a majority (unanimous for 2 nodes)
// grants the lock; otherwise returns Acquired=false along with the active holder and token.
func (m *KVMesh) AcquireLock(ctx context.Context, name string, ttl time.Duration) LockDecision {
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	ttlMS := uint32(ttl.Milliseconds())
	now := time.Now()

	m.mu.Lock()
	if cur, ok := m.locks[name]; ok && cur.Holder != "" && now.Before(cur.ExpiresAt) && cur.Holder != m.nodeID {
		rem := uint32(time.Until(cur.ExpiresAt).Milliseconds())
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
	m.lamport++
	ts := m.lamport
	token := m.lastToken + 1
	if ts > token {
		token = ts
	}
	m.lastToken = token

	if len(m.peers) == 0 || m.conn == nil {
		m.locks[name] = lockEntry{
			Holder:    m.nodeID,
			Token:     token,
			ExpiresAt: now.Add(ttl),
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
	m.mu.Unlock()

	msgID := m.msgSeq.Add(1)
	voteCh := make(chan lockVote, len(m.peers))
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
	var denied lockVote
	hasDeny := false

	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()

	received := 0
	for grants < quorum && received < len(m.peers) {
		select {
		case v := <-voteCh:
			received++
			if v.granted {
				grants++
			} else if !hasDeny {
				hasDeny = true
				denied = v
			}
		case <-timer.C:
			received = len(m.peers)
		case <-ctx.Done():
			received = len(m.peers)
		}
	}

	if grants >= quorum && !hasDeny {
		m.mu.Lock()
		m.locks[name] = lockEntry{
			Holder:    m.nodeID,
			Token:     token,
			ExpiresAt: time.Now().Add(ttl),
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

	// Roll back any partial peer grant
	m.broadcast(wire.KVSyncMsg{
		Op:        wire.KVSyncOpLockRelease,
		MsgID:     m.msgSeq.Add(1),
		LamportTS: ts + 1,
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

// ReleaseLock releases a held distributed lock if holder and fencing token match.
func (m *KVMesh) ReleaseLock(name string, token uint64) (bool, LockDecision) {
	now := time.Now()
	m.mu.Lock()
	cur, ok := m.locks[name]
	if !ok || !now.Before(cur.ExpiresAt) {
		delete(m.locks, name)
		m.mu.Unlock()
		return false, LockDecision{LockName: name, Held: false}
	}
	if cur.Holder != m.nodeID || (token != 0 && cur.Token != token) {
		dec := LockDecision{
			LockName:    name,
			Held:        true,
			Holder:      cur.Holder,
			Token:       cur.Token,
			RemainingMS: uint32(time.Until(cur.ExpiresAt).Milliseconds()),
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
	if !ok || cur.Holder == "" || !now.Before(cur.ExpiresAt) {
		return LockDecision{LockName: name, Held: false}
	}
	return LockDecision{
		LockName:    name,
		Held:        true,
		Holder:      cur.Holder,
		Token:       cur.Token,
		RemainingMS: uint32(time.Until(cur.ExpiresAt).Milliseconds()),
	}
}

// Stats computes live replication telemetry and a deterministic 64-bit SipHash-2-4 digest
// across all sorted live KV entries so convergence can be verified bit-for-bit.
func (m *KVMesh) Stats() KVMeshStats {
	now := time.Now()
	m.mu.RLock()
	keys := make([]string, 0, len(m.kv))
	for k, e := range m.kv {
		if !e.Deleted {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	var raw []byte
	for _, k := range keys {
		e := m.kv[k]
		var lenHdr [12]byte
		binary.BigEndian.PutUint16(lenHdr[0:2], uint16(len(k)))
		binary.BigEndian.PutUint16(lenHdr[2:4], uint16(len(e.Value)))
		binary.BigEndian.PutUint64(lenHdr[4:12], e.Lamport)
		raw = append(raw, lenHdr[:]...)
		raw = append(raw, k...)
		raw = append(raw, e.Value...)
	}

	var activeLocks uint32
	for _, l := range m.locks {
		if l.Holder != "" && now.Before(l.ExpiresAt) {
			activeLocks++
		}
	}
	lamport := m.lamport
	m.mu.RUnlock()

	digest := wire.SipHash24(m.k0, m.k1, raw)
	return KVMeshStats{
		NodeID:             m.nodeID,
		LiveKeys:           uint32(len(keys)),
		ActiveLocks:        activeLocks,
		LamportTS:          lamport,
		StateDigest:        digest,
		SyncSent:           m.sentCnt.Load(),
		SyncApplied:        m.appCnt.Load(),
		AuthRejected:       m.authRej.Load(),
		AntiEntropyRepairs: m.aeRepairs.Load(),
		BlobsReceived:      m.blobsRecv.Load(),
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
	m.blobAcks[hashPrefix] = ackCh
	m.blobMu.Unlock()
	defer func() {
		m.blobMu.Lock()
		delete(m.blobAcks, hashPrefix)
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
