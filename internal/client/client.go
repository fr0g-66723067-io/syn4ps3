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

// ErrRetriesExhausted is returned when no matching ack == seq reply arrives within maxRetries.
var ErrRetriesExhausted = errors.New("client: max retries exhausted without matching ack")

// Reply contains the decoded kernel-generated XDP_TX inference response.
type Reply struct {
	Seq     uint32
	Ack     uint32
	Output  [wire.OutputLen]int8
	Retries int
	RTT     time.Duration
}

// Client implements a concurrency-safe stop-and-wait reliability layer over IPv4 UDP.
type Client struct {
	mu         sync.Mutex
	conn       *net.UDPConn
	timeout    time.Duration
	maxRetries int
	nextSeq    uint32
}

// Dial opens a connected IPv4 UDP socket to remoteAddr (e.g. "10.99.0.2:9999").
func Dial(remoteAddr string, timeout time.Duration, maxRetries int, startSeq uint32) (*Client, error) {
	return DialLocalPort(remoteAddr, 0, timeout, maxRetries, startSeq)
}

// DialLocalPort opens a connected IPv4 UDP socket optionally bound to localPort (0 = ephemeral).
func DialLocalPort(remoteAddr string, localPort int, timeout time.Duration, maxRetries int, startSeq uint32) (*Client, error) {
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
		return nil, fmt.Errorf("resolve udp4 %q: %w", remoteAddr, err)
	}
	var laddr *net.UDPAddr
	if localPort > 0 {
		laddr = &net.UDPAddr{Port: localPort}
	}
	conn, err := net.DialUDP("udp4", laddr, raddr)
	if err != nil {
		return nil, fmt.Errorf("dial udp4 %q: %w", remoteAddr, err)
	}

	return &Client{
		conn:       conn,
		timeout:    timeout,
		maxRetries: maxRetries,
		nextSeq:    startSeq,
	}, nil
}

// Close closes the underlying UDP socket.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Send transmits input with the next monotonically increasing sequence number
// (wrapping 0xFFFFFFFF -> 1 per RFC 1982 while reserving 0 as invalid).
func (c *Client) Send(input [wire.PayloadLen]int8) (Reply, error) {
	return c.SendContext(context.Background(), input)
}

// SendContext transmits input with the next sequence number, honoring ctx cancellation.
func (c *Client) SendContext(ctx context.Context, input [wire.PayloadLen]int8) (Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	seq := c.nextSeq
	c.nextSeq++
	if c.nextSeq == 0 {
		c.nextSeq = 1
	}
	return c.sendSeqLocked(ctx, seq, input)
}

// SendSeq transmits input using an explicit sequence number, retransmitting on
// timeout up to maxRetries until an XDP_TX reply with ack == seq arrives.
func (c *Client) SendSeq(seq uint32, input [wire.PayloadLen]int8) (Reply, error) {
	return c.SendSeqContext(context.Background(), seq, input)
}

// SendSeqContext transmits input using an explicit sequence number, honoring ctx cancellation.
func (c *Client) SendSeqContext(ctx context.Context, seq uint32, input [wire.PayloadLen]int8) (Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sendSeqLocked(ctx, seq, input)
}

func (c *Client) sendSeqLocked(ctx context.Context, seq uint32, input [wire.PayloadLen]int8) (Reply, error) {
	reqBytes := wire.NewRequest(seq, input).MarshalBinary()
	buf := make([]byte, 256)
	start := time.Now()

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return Reply{}, err
		}
		writeDeadline := time.Now().Add(c.timeout)
		if dl, ok := ctx.Deadline(); ok && dl.Before(writeDeadline) {
			writeDeadline = dl
		}
		if err := c.conn.SetWriteDeadline(writeDeadline); err != nil {
			return Reply{}, fmt.Errorf("set write deadline: %w", err)
		}
		if _, err := c.conn.Write(reqBytes); err != nil {
			return Reply{}, fmt.Errorf("udp write seq=%d attempt=%d: %w", seq, attempt, err)
		}

		deadline := time.Now().Add(c.timeout)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		for {
			if err := ctx.Err(); err != nil {
				return Reply{}, err
			}
			if err := c.conn.SetReadDeadline(deadline); err != nil {
				return Reply{}, fmt.Errorf("set read deadline: %w", err)
			}

			n, err := c.conn.Read(buf)
			if err != nil {
				var netErr net.Error
				if errors.As(err, &netErr) && netErr.Timeout() {
					if ctx.Err() != nil {
						return Reply{}, ctx.Err()
					}
					break // retransmit on timeout
				}
				return Reply{}, fmt.Errorf("udp read seq=%d attempt=%d: %w", seq, attempt, err)
			}

			resp, err := wire.UnmarshalBinary(buf[:n])
			if err != nil {
				continue // ignore malformed frames
			}
			if (resp.Flags & wire.FlagResp) == 0 {
				continue
			}
			if resp.Ack != seq {
				continue // ignore stale or mismatched ack
			}

			return Reply{
				Seq:     seq,
				Ack:     resp.Ack,
				Output:  resp.Result(),
				Retries: attempt,
				RTT:     time.Since(start),
			}, nil
		}
	}

	return Reply{}, fmt.Errorf("%w (seq=%d, attempts=%d)", ErrRetriesExhausted, seq, c.maxRetries+1)
}
