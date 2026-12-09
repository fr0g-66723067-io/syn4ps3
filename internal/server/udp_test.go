package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func testModel() nn.Model {
	var m nn.Model
	m.W1[0][0] = 3
	m.W1[1][1] = 2
	m.W2[0][0] = 2
	m.W2[1][1] = 4
	m.B2[2] = 16
	m.Shift1 = 1
	m.Shift2 = 1
	return m
}

func TestUDPServerRoundTripDedupAndClose(t *testing.T) {
	m := testModel()
	srv, err := ListenUDP("127.0.0.1:0", m)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	cl, err := client.Dial(srv.Addr(), 250*time.Millisecond, 2, 1)
	if err != nil {
		cancel()
		t.Fatalf("Dial: %v", err)
	}
	defer cl.Close()

	in := [wire.PayloadLen]int8{10, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}
	want := m.Forward(in)

	rep1, err := cl.SendSeq(10, in)
	if err != nil {
		t.Fatalf("SendSeq(10): %v", err)
	}
	if rep1.Output != want || rep1.Ack != 10 {
		t.Fatalf("unexpected reply: got=%+v wantOut=%v", rep1, want)
	}

	// Same seq=10 must hit replay cache (ReplayDup++).
	repDup, err := cl.SendSeq(10, in)
	if err != nil {
		t.Fatalf("replay SendSeq(10): %v", err)
	}
	if repDup.Output != want {
		t.Fatalf("replay output mismatch: got=%v want=%v", repDup.Output, want)
	}

	// Older seq=9 must be dropped (DropDup++).
	clOld, err := client.DialLocalPort(srv.Addr(), 0, 40*time.Millisecond, 0, 1)
	if err != nil {
		t.Fatalf("DialLocalPort: %v", err)
	}
	defer clOld.Close()
	if _, err := clOld.SendSeq(5, in); err != nil {
		t.Fatalf("SendSeq(5): %v", err)
	}
	if _, err := clOld.SendSeq(4, in); err == nil {
		t.Fatalf("expected timeout on older seq=4 drop")
	}

	st := srv.Stats()
	if st.RxValid < 3 || st.TxOK < 3 || st.ReplayDup < 1 || st.DropDup < 1 {
		t.Fatalf("unexpected server stats: %+v", st)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve exit: %v", err)
	}
	// Idempotent Close must not fail.
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestUDPServerBoundedPeerEviction(t *testing.T) {
	m := testModel()
	srv, err := ListenUDP("127.0.0.1:0", m)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	srv.SetPeerLimits(2, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	in := [wire.PayloadLen]int8{4, 5, 6}
	dst, _ := net.ResolveUDPAddr("udp4", srv.Addr())
	for i := 0; i < 4; i++ {
		c, err := net.DialUDP("udp4", nil, dst)
		if err != nil {
			t.Fatalf("DialUDP: %v", err)
		}
		req := wire.NewRequest(1, in)
		_, _ = c.Write(req.MarshalBinary())
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 128)
		if _, err := c.Read(buf); err != nil {
			c.Close()
			t.Fatalf("peer %d read: %v", i, err)
		}
		c.Close()
	}

	st := srv.Stats()
	if st.Evicted < 2 {
		t.Fatalf("expected >=2 peer evictions with maxPeers=2, got %+v", st)
	}
	cancel()
}
