package client

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func startMockResponder(t *testing.T, dropFirst int32, sendStaleAck bool) (*net.UDPConn, string) {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}

	var seen atomic.Int32
	go func() {
		buf := make([]byte, 256)
		for {
			n, raddr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req, err := wire.UnmarshalBinary(buf[:n])
			if err != nil || (req.Flags&wire.FlagReq) == 0 {
				continue
			}
			c := seen.Add(1)
			if c <= dropFirst {
				continue
			}
			if sendStaleAck {
				stale := wire.Frame{
					Magic: wire.Magic,
					Seq:   req.Seq,
					Ack:   req.Seq + 99,
					Flags: wire.FlagResp,
				}
				_, _ = srv.WriteToUDP(stale.MarshalBinary(), raddr)
			}
			resp := wire.Frame{
				Magic: wire.Magic,
				Seq:   req.Seq,
				Ack:   req.Seq,
				Flags: wire.FlagResp,
			}
			resp.Payload[0] = 11
			resp.Payload[1] = -22
			resp.Payload[2] = 33
			resp.Payload[3] = -44
			_, _ = srv.WriteToUDP(resp.MarshalBinary(), raddr)
		}
	}()

	t.Cleanup(func() { _ = srv.Close() })
	return srv, srv.LocalAddr().String()
}

func TestClientRetryAndStaleAckFiltering(t *testing.T) {
	_, addr := startMockResponder(t, 2, true)

	cl, err := Dial(addr, 40*time.Millisecond, 4, 1)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cl.Close()

	reply, err := cl.Send([wire.PayloadLen]int8{1, 2, 3})
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if reply.Seq != 1 || reply.Ack != 1 {
		t.Fatalf("unexpected seq/ack: %+v", reply)
	}
	if reply.Retries != 2 {
		t.Fatalf("expected 2 retries, got %d", reply.Retries)
	}
	wantOut := [wire.OutputLen]int8{11, -22, 33, -44}
	if reply.Output != wantOut {
		t.Fatalf("output mismatch: got %v, want %v", reply.Output, wantOut)
	}
}

func TestClientRetriesExhausted(t *testing.T) {
	_, addr := startMockResponder(t, 100, false)

	cl, err := Dial(addr, 25*time.Millisecond, 2, 1)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cl.Close()

	_, err = cl.Send([wire.PayloadLen]int8{7})
	if !errors.Is(err, ErrRetriesExhausted) {
		t.Fatalf("expected ErrRetriesExhausted, got %v", err)
	}
}
