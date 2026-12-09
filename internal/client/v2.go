package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// V2Reply holds a decoded response frame plus RTT and retry telemetry.
type V2Reply struct {
	Frame   wire.V2Frame
	Retries int
	RTT     time.Duration
}

// V2Client is a concurrency-safe stop-and-wait reliable UDP client for the 272-byte SYN5 v2 protocol.
type V2Client struct {
	mu         sync.Mutex
	conn       *net.UDPConn
	timeout    time.Duration
	maxRetries int
	nextSeq    uint32
}

// DialV2 opens a connected IPv4 UDP socket to a syn4ps3 v2 endpoint (e.g. "10.99.2.2:9998").
func DialV2(remoteAddr string, timeout time.Duration, maxRetries int, startSeq uint32) (*V2Client, error) {
	if timeout <= 0 {
		timeout = 200 * time.Millisecond
	}
	if maxRetries < 0 {
		maxRetries = 0
	}
	if startSeq == 0 {
		startSeq = 1
	}
	raddr, err := net.ResolveUDPAddr("udp4", remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve v2 udp4 %q: %w", remoteAddr, err)
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return nil, fmt.Errorf("dial v2 udp4 %q: %w", remoteAddr, err)
	}
	return &V2Client{
		conn:       conn,
		timeout:    timeout,
		maxRetries: maxRetries,
		nextSeq:    startSeq,
	}, nil
}

// Close closes the underlying UDP socket.
func (c *V2Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// NextSeq returns the next monotonic non-zero sequence number.
func (c *V2Client) NextSeq() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nextSeqLocked()
}

func (c *V2Client) nextSeqLocked() uint32 {
	seq := c.nextSeq
	c.nextSeq++
	if c.nextSeq == 0 {
		c.nextSeq = 1
	}
	return seq
}

func isSignedControlOpcode(op uint8) bool {
	return op >= wire.V2OpWeightDelta && op <= wire.V2OpSwarmForward
}

// Exchange transmits a v2 request frame and waits for a response matching
// ack == req.Seq and opcode == req.Opcode | V2OpRespBit.
func (c *V2Client) Exchange(req wire.V2Frame) (V2Reply, error) {
	return c.ExchangeContext(context.Background(), req)
}

// ExchangeContext transmits a v2 request frame honoring ctx cancellation.
func (c *V2Client) ExchangeContext(ctx context.Context, req wire.V2Frame) (V2Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if req.Seq == 0 {
		if isSignedControlOpcode(req.Opcode) {
			return V2Reply{}, fmt.Errorf("v2 exchange: signed control opcode 0x%02x must set non-zero Seq before signing", req.Opcode)
		}
		req.Seq = c.nextSeqLocked()
	}
	wantOp := req.Opcode | wire.V2OpRespBit
	raw := req.MarshalBinary()
	buf := make([]byte, 512)
	start := time.Now()

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return V2Reply{}, err
		}
		writeDeadline := time.Now().Add(c.timeout)
		if dl, ok := ctx.Deadline(); ok && dl.Before(writeDeadline) {
			writeDeadline = dl
		}
		if err := c.conn.SetWriteDeadline(writeDeadline); err != nil {
			return V2Reply{}, fmt.Errorf("v2 set write deadline: %w", err)
		}
		if _, err := c.conn.Write(raw); err != nil {
			return V2Reply{}, fmt.Errorf("v2 udp write: %w", err)
		}
		deadline := time.Now().Add(c.timeout)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		for {
			if err := ctx.Err(); err != nil {
				return V2Reply{}, err
			}
			if err := c.conn.SetReadDeadline(deadline); err != nil {
				return V2Reply{}, fmt.Errorf("v2 set read deadline: %w", err)
			}
			n, err := c.conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					if ctx.Err() != nil {
						return V2Reply{}, ctx.Err()
					}
					break
				}
				return V2Reply{}, fmt.Errorf("v2 udp read: %w", err)
			}
			resp, err := wire.UnmarshalV2(buf[:n])
			if err != nil {
				continue
			}
			if resp.Opcode != wantOp || resp.Ack != req.Seq {
				continue
			}
			return V2Reply{
				Frame:   resp,
				Retries: attempt,
				RTT:     time.Since(start),
			}, nil
		}
	}

	return V2Reply{}, fmt.Errorf("%w (v2 seq=%d op=0x%02x)", ErrRetriesExhausted, req.Seq, req.Opcode)
}
