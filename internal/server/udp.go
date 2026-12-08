package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

type peerState struct {
	lastSeq uint32
	lastOut [wire.OutputLen]int8
}

// UDPStats tracks userspace baseline counters matching the XDP program semantics.
type UDPStats struct {
	RxValid   uint64
	TxOK      uint64
	DropDup   uint64
	ReplayDup uint64
}

// UDPServer implements the exact syn4ps3 wire protocol and fixed-point MLP in userspace
// for apples-to-apples latency and throughput benchmarking against XDP.
type UDPServer struct {
	conn  *net.UDPConn
	model nn.Model

	mu    sync.Mutex
	peers map[string]peerState
	stats UDPStats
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
		conn:  conn,
		model: model,
		peers: make(map[string]peerState),
	}, nil
}

// Serve runs the packet loop until ctx is cancelled.
func (s *UDPServer) Serve(ctx context.Context) error {
	defer s.conn.Close()
	buf := make([]byte, 256)

	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, raddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("udp read: %w", err)
		}

		req, err := wire.UnmarshalBinary(buf[:n])
		if err != nil || (req.Flags&wire.FlagReq) == 0 {
			continue
		}
		if req.Seq == 0 {
			s.mu.Lock()
			s.stats.DropDup++
			s.mu.Unlock()
			continue
		}

		key := raddr.String()
		var out [wire.OutputLen]int8
		replayed := false
		dropped := false

		s.mu.Lock()
		s.stats.RxValid++
		if st, ok := s.peers[key]; ok {
			diff := int32(req.Seq - st.lastSeq)
			if diff < 0 {
				s.stats.DropDup++
				dropped = true
			} else if diff == 0 {
				out = st.lastOut
				s.stats.ReplayDup++
				replayed = true
			}
		}
		s.mu.Unlock()

		if dropped {
			continue
		}
		if !replayed {
			out = s.model.Forward(req.Payload)
			s.mu.Lock()
			s.peers[key] = peerState{lastSeq: req.Seq, lastOut: out}
			s.mu.Unlock()
		}

		resp := wire.Frame{
			Magic: wire.Magic,
			Seq:   req.Seq,
			Ack:   req.Seq,
			Flags: wire.FlagResp,
		}
		copy(resp.Payload[:wire.OutputLen], out[:])
		if _, err := s.conn.WriteToUDP(resp.MarshalBinary(), raddr); err == nil {
			s.mu.Lock()
			s.stats.TxOK++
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
