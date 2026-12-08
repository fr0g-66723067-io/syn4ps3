package client

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// V2Reply holds a decoded response frame plus RTT and retry telemetry.
type V2Reply struct {
	Frame   wire.V2Frame
	Retries int
	RTT     time.Duration
}

// V2Client is a stop-and-wait reliable UDP client for the 272-byte SYN5 v2 protocol.
type V2Client struct {
	conn       *net.UDPConn
	timeout    time.Duration
	maxRetries int
	nextSeq    uint32
}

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
		return nil, err
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return nil, err
	}
	return &V2Client{
		conn:       conn,
		timeout:    timeout,
		maxRetries: maxRetries,
		nextSeq:    startSeq,
	}, nil
}

func (c *V2Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *V2Client) NextSeq() uint32 {
	seq := c.nextSeq
	c.nextSeq++
	if c.nextSeq == 0 {
		c.nextSeq = 1
	}
	return seq
}

// Exchange transmits a v2 request frame and waits for a response matching
// ack == req.Seq and opcode == req.Opcode | V2OpRespBit.
func (c *V2Client) Exchange(req wire.V2Frame) (V2Reply, error) {
	if req.Seq == 0 {
		req.Seq = c.NextSeq()
	}
	wantOp := req.Opcode | wire.V2OpRespBit
	raw := req.MarshalBinary()
	buf := make([]byte, 512)
	start := time.Now()

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if _, err := c.conn.Write(raw); err != nil {
			return V2Reply{}, fmt.Errorf("v2 udp write: %w", err)
		}
		deadline := time.Now().Add(c.timeout)
		for {
			if err := c.conn.SetReadDeadline(deadline); err != nil {
				return V2Reply{}, err
			}
			n, err := c.conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				return V2Reply{}, err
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
