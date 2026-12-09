package server

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

const (
	// DefaultMaxPeers bounds the per-client dedup/replay table against spoofed-port OOM DoS.
	DefaultMaxPeers = 4096
	// DefaultPeerTTL expires idle peer entries.
	DefaultPeerTTL = 5 * time.Minute
)

type peerState struct {
	key      string
	lastSeq  uint32
	lastOut  [wire.OutputLen]int8
	lastSeen time.Time
	elem     *list.Element
}

// UDPStats tracks userspace baseline counters matching the XDP program semantics.
type UDPStats struct {
	RxValid   uint64
	TxOK      uint64
	DropDup   uint64
	ReplayDup uint64
	TxErr     uint64
	Evicted   uint64
}

// UDPServer implements the exact syn4ps3 wire protocol and fixed-point MLP in userspace
// for apples-to-apples latency and throughput benchmarking against XDP.
type UDPServer struct {
	conn     *net.UDPConn
	model    nn.Model
	maxPeers int
	peerTTL  time.Duration

	closeOnce sync.Once
	mu        sync.Mutex
	peers     map[string]*peerState
	lru       *list.List
	stats     UDPStats
}

// ListenUDP starts a userspace IPv4 UDP inference server on listenAddr (e.g. "10.99.0.2:9999").
func ListenUDP(listenAddr string, model nn.Model) (*UDPServer, error) {
	if err := model.Validate(); err != nil {
		return nil, err
	}
	addr, err := net.ResolveUDPAddr("udp4", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve udp4 %q: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("listen udp4 %q: %w", listenAddr, err)
	}
	return &UDPServer{
		conn:     conn,
		model:    model,
		maxPeers: DefaultMaxPeers,
		peerTTL:  DefaultPeerTTL,
		peers:    make(map[string]*peerState),
		lru:      list.New(),
	}, nil
}

// SetPeerLimits overrides the bounded peer table capacity and idle TTL.
func (s *UDPServer) SetPeerLimits(maxPeers int, ttl time.Duration) {
	s.mu.Lock()
	if maxPeers > 0 {
		s.maxPeers = maxPeers
	}
	if ttl > 0 {
		s.peerTTL = ttl
	}
	s.mu.Unlock()
}

// Addr returns the bound local UDP address string.
func (s *UDPServer) Addr() string {
	if s.conn == nil {
		return ""
	}
	return s.conn.LocalAddr().String()
}

// Close closes the underlying UDP socket idempotently.
func (s *UDPServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.conn != nil {
			err = s.conn.Close()
		}
	})
	return err
}

// Serve runs the packet loop until ctx is cancelled or Close is called.
func (s *UDPServer) Serve(ctx context.Context) error {
	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-stopCh:
		}
	}()
	defer s.Close()

	buf := make([]byte, 256)
	for {
		n, raddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("udp read: %w", err)
		}

		req, err := wire.UnmarshalBinary(buf[:n])
		if err != nil || (req.Flags&wire.FlagReq) == 0 {
			continue
		}

		now := time.Now()
		key := raddr.String()
		var out [wire.OutputLen]int8
		replayed := false
		dropped := false

		s.mu.Lock()
		if req.Seq == 0 {
			s.stats.DropDup++
			s.mu.Unlock()
			continue
		}
		s.stats.RxValid++
		if st, ok := s.peers[key]; ok {
			if s.peerTTL > 0 && now.Sub(st.lastSeen) >= s.peerTTL {
				s.lru.Remove(st.elem)
				delete(s.peers, key)
				s.stats.Evicted++
			} else {
				diff := int32(req.Seq - st.lastSeq)
				if diff < 0 {
					s.stats.DropDup++
					dropped = true
				} else if diff == 0 {
					out = st.lastOut
					st.lastSeen = now
					s.lru.MoveToFront(st.elem)
					s.stats.ReplayDup++
					replayed = true
				}
			}
		}
		if !dropped && !replayed {
			out = s.model.Forward(req.Payload)
			if st, ok := s.peers[key]; ok {
				st.lastSeq = req.Seq
				st.lastOut = out
				st.lastSeen = now
				s.lru.MoveToFront(st.elem)
			} else {
				for s.maxPeers > 0 && len(s.peers) >= s.maxPeers {
					back := s.lru.Back()
					if back == nil {
						break
					}
					old := back.Value.(*peerState)
					s.lru.Remove(back)
					delete(s.peers, old.key)
					s.stats.Evicted++
				}
				ps := &peerState{key: key, lastSeq: req.Seq, lastOut: out, lastSeen: now}
				ps.elem = s.lru.PushFront(ps)
				s.peers[key] = ps
			}
		}
		s.mu.Unlock()

		if dropped {
			continue
		}

		resp := wire.Frame{
			Magic: wire.Magic,
			Seq:   req.Seq,
			Ack:   req.Seq,
			Flags: wire.FlagResp,
		}
		copy(resp.Payload[:wire.OutputLen], out[:])
		_ = s.conn.SetWriteDeadline(now.Add(200 * time.Millisecond))
		if _, err := s.conn.WriteToUDP(resp.MarshalBinary(), raddr); err == nil {
			s.mu.Lock()
			s.stats.TxOK++
			s.mu.Unlock()
		} else {
			s.mu.Lock()
			s.stats.TxErr++
			s.mu.Unlock()
		}
	}
}

// Stats returns a snapshot of server counters.
func (s *UDPServer) Stats() UDPStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
