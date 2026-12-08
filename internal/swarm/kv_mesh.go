package swarm

import (
	"context"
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

// KVMeshStats summarizes live peer-to-peer binary replication & locking telemetry.
type KVMeshStats struct {
	NodeID       string `json:"node_id"`
	LiveKeys     uint32 `json:"live_keys"`
	ActiveLocks  uint32 `json:"active_locks"`
	LamportTS    uint64 `json:"lamport_ts"`
	StateDigest  uint64 `json:"state_digest"`
	SyncSent     uint64 `json:"sync_sent"`
	SyncApplied  uint64 `json:"sync_applied"`
	AuthRejected uint64 `json:"auth_rejected"`
	PeerCount    uint32 `json:"peer_count"`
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

	msgSeq  atomic.Uint32
	sentCnt atomic.Uint64
	appCnt  atomic.Uint64
	authRej atomic.Uint64

	mu        sync.RWMutex
	lamport   uint64
	lastToken uint64
	kv        map[string]kvEntry
	locks     map[string]lockEntry

	voteMu sync.Mutex
	votes  map[uint32]chan lockVote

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
		nodeID: nodeID,
		k0:     k0,
		k1:     k1,
		peers:  resolved,
		conn:   conn,
		kv:     make(map[string]kvEntry),
		locks:  make(map[string]lockEntry),
		votes:  make(map[uint32]chan lockVote),
		done:   make(chan struct{}),
	}
	if conn != nil {
		go m.recvLoop()
	}
	return m, nil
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
		NodeID:       m.nodeID,
		LiveKeys:     uint32(len(keys)),
		ActiveLocks:  activeLocks,
		LamportTS:    lamport,
		StateDigest:  digest,
		SyncSent:     m.sentCnt.Load(),
		SyncApplied:  m.appCnt.Load(),
		AuthRejected: m.authRej.Load(),
		PeerCount:    uint32(len(m.peers)),
	}
}
