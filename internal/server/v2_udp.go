package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// V2UDPConfig configures an unprivileged cross-OS userspace v2 ("SYN5") UDP server
// implementing the same wire semantics as bpf/xdp_v2.c for local development, macOS/Windows
// workflows, and apples-to-apples userspace vs. XDP benchmarking.
type V2UDPConfig struct {
	// Models maps model_id (0..7) to its initial quantized V2Model. At least one model is required.
	Models map[uint8]nn.V2Model

	// AuthK0 and AuthK1 hold the 128-bit SipHash-2-4 key used to authenticate OP_WEIGHT_DELTA,
	// OP_POLICY_SET, and OP_FLOW_RESET and sign their replies. When both are zero, authenticated
	// control opcodes are rejected (matching XDP fail-closed behavior).
	AuthK0 uint64
	AuthK1 uint64

	// Initial policy fields applied to every loaded model slot.
	PolicyMask    uint32
	InlineEnforce bool
	EvalStride    uint8 // clamped to [1..64], default 8
	ConfThreshold uint8 // 0..255, default 80
	InlineModelID uint8 // 0..7
}

// V2UDPStats snapshots userspace v2 server counters matching bpf/xdp_v2.c v2_stats_map.
type V2UDPStats struct {
	RxValid      uint64
	TxOK         uint64
	PolicyDrop   uint64
	TailCalls    uint64
	WeightUpdate uint64
	PolicySet    uint64
	FlowReset    uint64
	AuthFail     uint64
	FlowPackets  uint64
	RingEmit     uint64
	InlineAllow  uint64
	InlineDrop   uint64
	TxErr        uint64
}

type v2SlotCtrl struct {
	loaded        bool
	activeSlot    uint8
	policyMask    uint32
	inlineEnforce uint8
	evalStride    uint8
	confThreshold uint8
	inlineModelID uint8
	lastSeq       uint32
	replayMask    uint64
}

// V2UDPServer implements the 272-byte "SYN5" v2 inference and authenticated control protocol
// in pure Go userspace with bit-exact parity to bpf/xdp_v2.c.
type V2UDPServer struct {
	conn       *net.UDPConn
	start      time.Time
	luts       nn.V2LUTs
	authK0     uint64
	authK1     uint64
	prevAuthK0 uint64
	prevAuthK1 uint64

	closeOnce sync.Once
	mu        sync.Mutex
	models    [wire.V2MaxModels][2]nn.V2Model
	ctrls     [wire.V2MaxModels]v2SlotCtrl
	stats     V2UDPStats
}

// ListenV2UDP starts an unprivileged IPv4 UDP v2 ("SYN5") server on listenAddr (e.g. "127.0.0.1:9998").
func ListenV2UDP(listenAddr string, cfg V2UDPConfig) (*V2UDPServer, error) {
	if len(cfg.Models) == 0 {
		return nil, fmt.Errorf("v2 udp server requires at least one model")
	}
	stride := cfg.EvalStride
	if stride == 0 {
		stride = 8
	} else if stride > 64 {
		stride = 64
	}
	var inlineEn uint8
	if cfg.InlineEnforce {
		inlineEn = 1
	}

	s := &V2UDPServer{
		start:  time.Now(),
		luts:   nn.DefaultV2LUTs(),
		authK0: cfg.AuthK0,
		authK1: cfg.AuthK1,
	}

	for id, m := range cfg.Models {
		if id >= wire.V2MaxModels {
			return nil, fmt.Errorf("model_id %d out of range [0..%d]", id, wire.V2MaxModels-1)
		}
		if err := m.Validate(); err != nil {
			return nil, fmt.Errorf("validate model_id %d: %w", id, err)
		}
		s.models[id][0] = m
		s.models[id][1] = m
		s.ctrls[id] = v2SlotCtrl{
			loaded:        true,
			activeSlot:    0,
			policyMask:    cfg.PolicyMask,
			inlineEnforce: inlineEn,
			evalStride:    stride,
			confThreshold: cfg.ConfThreshold,
			inlineModelID: cfg.InlineModelID & (wire.V2MaxModels - 1),
		}
	}

	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve v2 udp %q: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen v2 udp %q: %w", listenAddr, err)
	}
	s.conn = conn
	return s, nil
}

// Addr returns the bound local UDP address string.
func (s *V2UDPServer) Addr() string {
	if s.conn == nil {
		return ""
	}
	return s.conn.LocalAddr().String()
}

// Close closes the underlying UDP socket idempotently.
func (s *V2UDPServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.conn != nil {
			err = s.conn.Close()
		}
	})
	return err
}

// RotateAuthKey updates the active 128-bit SipHash-2-4 key without restarting the UDP server.
// When keepPrev is true and the key changed, the previous active key stays accepted in a grace
// slot for incoming authenticated control frames while replies are signed with the new active key.
func (s *V2UDPServer) RotateAuthKey(newK0, newK1 uint64, keepPrev bool) error {
	if newK0 == 0 && newK1 == 0 {
		return wire.ErrZeroAuthKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if keepPrev {
		if s.authK0 != newK0 || s.authK1 != newK1 {
			s.prevAuthK0, s.prevAuthK1 = s.authK0, s.authK1
		}
	} else {
		s.prevAuthK0, s.prevAuthK1 = 0, 0
	}
	s.authK0, s.authK1 = newK0, newK1
	return nil
}

// SwapModel atomically loads m into the inactive slot of modelID and flips active_slot.
func (s *V2UDPServer) SwapModel(modelID uint8, m nn.V2Model) (uint8, error) {
	if modelID >= wire.V2MaxModels {
		return 0, fmt.Errorf("model_id %d out of range [0..%d]", modelID, wire.V2MaxModels-1)
	}
	if err := m.Validate(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.ctrls[modelID]
	nextSlot := (c.activeSlot ^ 1) & 1
	s.models[modelID][nextSlot] = m
	c.activeSlot = nextSlot
	if !c.loaded {
		c.loaded = true
		c.evalStride = 8
	}
	return nextSlot, nil
}

// Stats returns a snapshot of the v2 userspace server counters.
func (s *V2UDPServer) Stats() V2UDPStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// checkControlReplayLocked mirrors bpf/xdp_v2.c 64-entry sliding replay window on updateSeq.
func checkControlReplayLocked(c *v2SlotCtrl, updateSeq uint32) bool {
	if updateSeq == 0 {
		return false
	}
	if c.lastSeq == 0 && c.replayMask == 0 {
		c.lastSeq = updateSeq
		c.replayMask = 1
		return true
	}
	diff := int32(updateSeq - c.lastSeq)
	if diff > 0 {
		shift := uint32(diff)
		if shift >= 64 {
			c.replayMask = 1
		} else {
			c.replayMask = (c.replayMask << shift) | 1
		}
		c.lastSeq = updateSeq
		return true
	}
	age := uint32(-diff)
	if age >= 64 {
		return false
	}
	bit := uint64(1) << age
	if (c.replayMask & bit) != 0 {
		return false
	}
	c.replayMask |= bit
	return true
}

func clampInt32Add(a, b int32) int32 {
	sum := int64(a) + int64(b)
	if sum < math.MinInt32 {
		return math.MinInt32
	}
	if sum > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(sum)
}

// Serve runs the packet loop until ctx is cancelled or Close is called.
func (s *V2UDPServer) Serve(ctx context.Context) error {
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

	buf := make([]byte, 512)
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
			return fmt.Errorf("v2 udp read: %w", err)
		}

		req, err := wire.UnmarshalV2(buf[:n])
		if err != nil || (req.Opcode&wire.V2OpRespBit) != 0 {
			continue
		}

		resp, send := s.handleFrame(req)
		if !send {
			continue
		}

		_ = s.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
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

func (s *V2UDPServer) handleFrame(req wire.V2Frame) (wire.V2Frame, bool) {
	mid := req.ModelID & (wire.V2MaxModels - 1)
	op := req.Opcode

	s.mu.Lock()
	defer s.mu.Unlock()

	s.stats.RxValid++
	ctrl := &s.ctrls[mid]

	switch op {
	case wire.V2OpPing:
		resp := req
		resp.Ack = req.Seq
		resp.Opcode = op | wire.V2OpRespBit
		resp.Body = [wire.V2BodyLen]byte{}
		binary.BigEndian.PutUint64(resp.Body[0:8], uint64(time.Since(s.start).Nanoseconds()))
		resp.Body[8] = ctrl.activeSlot & 1
		resp.Body[9] = wire.V2MaxModels
		resp.Body[10] = ctrl.inlineEnforce
		resp.Body[11] = ctrl.evalStride
		resp.Body[12] = ctrl.confThreshold
		return resp, true

	case wire.V2OpStats:
		resp := req
		resp.Ack = req.Seq
		resp.Opcode = op | wire.V2OpRespBit
		resp.Body = [wire.V2BodyLen]byte{}
		binary.BigEndian.PutUint64(resp.Body[0:8], s.stats.RxValid)
		binary.BigEndian.PutUint64(resp.Body[8:16], s.stats.TxOK)
		binary.BigEndian.PutUint64(resp.Body[16:24], s.stats.PolicyDrop)
		binary.BigEndian.PutUint64(resp.Body[24:32], s.stats.TailCalls)
		binary.BigEndian.PutUint64(resp.Body[32:40], s.stats.WeightUpdate)
		binary.BigEndian.PutUint64(resp.Body[40:48], s.stats.FlowPackets)
		binary.BigEndian.PutUint64(resp.Body[48:56], s.stats.RingEmit)
		binary.BigEndian.PutUint64(resp.Body[56:64], s.stats.InlineAllow)
		binary.BigEndian.PutUint64(resp.Body[64:72], s.stats.InlineDrop)
		return resp, true

	case wire.V2OpWeightDelta, wire.V2OpPolicySet, wire.V2OpFlowReset:
		updateSeq := binary.BigEndian.Uint32(req.Body[8:12])
		macOK := wire.VerifyV2ControlMAC(s.authK0, s.authK1, req)
		if !macOK && (s.prevAuthK0 != 0 || s.prevAuthK1 != 0) {
			macOK = wire.VerifyV2ControlMAC(s.prevAuthK0, s.prevAuthK1, req)
		}
		if !macOK || !checkControlReplayLocked(ctrl, updateSeq) {
			s.stats.AuthFail++
			return wire.V2Frame{}, false
		}
		resp := req
		resp.Ack = req.Seq
		resp.Opcode = op | wire.V2OpRespBit

		switch op {
		case wire.V2OpWeightDelta:
			if !ctrl.loaded {
				return wire.V2Frame{}, false
			}
			neuron := req.Body[12] & (wire.V2OutDim - 1)
			curSlot := ctrl.activeSlot & 1
			nextSlot := curSlot ^ 1
			nextM := s.models[mid][curSlot]
			db3 := int32(binary.BigEndian.Uint32(req.Body[29:33]))
			for j := 0; j < nn.V2H2Dim; j++ {
				nw := int32(nextM.W3[neuron][j]) + int32(int8(req.Body[13+j]))
				if nw < -127 {
					nw = -127
				} else if nw > 127 {
					nw = 127
				}
				nextM.W3[neuron][j] = int8(nw)
			}
			nextM.B3[neuron] = clampInt32Add(nextM.B3[neuron], db3)
			s.models[mid][nextSlot] = nextM
			ctrl.activeSlot = nextSlot
			s.stats.WeightUpdate++

			resp.Body[0] = nextSlot
			resp.Body[1] = neuron
			for i := 2; i < 24; i++ {
				resp.Body[i] = 0
			}

		case wire.V2OpPolicySet:
			newMask := binary.BigEndian.Uint32(req.Body[12:16])
			var newEn uint8
			if req.Body[16] != 0 {
				newEn = 1
			}
			newStr := req.Body[17]
			if newStr < 1 {
				newStr = 1
			} else if newStr > 64 {
				newStr = 64
			}
			newConf := req.Body[18]
			newMid := req.Body[19] & (wire.V2MaxModels - 1)
			ctrl.policyMask = newMask
			ctrl.inlineEnforce = newEn
			ctrl.evalStride = newStr
			ctrl.confThreshold = newConf
			ctrl.inlineModelID = newMid
			if mid != 0 {
				g := &s.ctrls[0]
				g.inlineEnforce = newEn
				g.evalStride = newStr
				g.inlineModelID = newMid
				if newMid == mid {
					g.policyMask = newMask
					g.confThreshold = newConf
				}
			}
			s.stats.PolicySet++

			resp.Body[0] = newEn
			resp.Body[1] = newStr
			resp.Body[2] = newConf
			resp.Body[3] = newMid
			for i := 4; i < 24; i++ {
				resp.Body[i] = 0
			}

		case wire.V2OpFlowReset:
			s.stats.FlowReset++
			resp.Body[0] = 1
			for i := 1; i < 24; i++ {
				resp.Body[i] = 0
			}
		}

		wire.SignV2ReplyMAC32(s.authK0, s.authK1, &resp)
		return resp, true

	case wire.V2OpInfer, wire.V2OpBatchInfer, wire.V2OpPolicyEnforce:
		if !ctrl.loaded {
			return wire.V2Frame{}, false
		}
		batchLen := 1
		if op == wire.V2OpBatchInfer {
			batchLen = int(req.BatchLen)
			if batchLen < 1 {
				batchLen = 1
			} else if batchLen > wire.V2MaxBatch {
				batchLen = wire.V2MaxBatch
			}
		}
		slot := ctrl.activeSlot & 1
		m := s.models[mid][slot]

		resp := req
		resp.Ack = req.Seq
		resp.Opcode = op | wire.V2OpRespBit
		resp.BatchLen = uint8(batchLen)
		resp.Body = [wire.V2BodyLen]byte{}

		for b := 0; b < batchLen; b++ {
			var in [nn.V2InDim]int8
			for i := 0; i < nn.V2InDim; i++ {
				in[i] = int8(req.Body[b*nn.V2InDim+i])
			}
			logits, pred, conf := m.Forward(in, s.luts)
			s.stats.TailCalls += 3

			if op == wire.V2OpPolicyEnforce && (ctrl.policyMask&(uint32(1)<<pred)) != 0 {
				s.stats.PolicyDrop++
				return wire.V2Frame{}, false
			}
			off := b * 16
			for o := 0; o < nn.V2OutDim; o++ {
				resp.Body[off+o] = byte(logits[o])
			}
			resp.Body[off+8] = pred
			resp.Body[off+9] = conf
			resp.Body[off+10] = slot
			resp.Body[off+11] = mid
		}
		return resp, true

	default:
		return wire.V2Frame{}, false
	}
}
