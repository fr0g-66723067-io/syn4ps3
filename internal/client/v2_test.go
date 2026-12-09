package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestV2ClientExchangeAndValidation(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer pc.Close()

	// Echo mock responder for V2 ping frames.
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(time.Second))
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			f, err := wire.UnmarshalV2(buf[:n])
			if err != nil {
				continue
			}
			rep := f
			rep.Ack = f.Seq
			rep.Opcode = f.Opcode | wire.V2OpRespBit
			_, _ = pc.WriteToUDP(rep.MarshalBinary(), addr)
		}
	}()

	cl, err := DialV2(pc.LocalAddr().String(), 200*time.Millisecond, 1, 1)
	if err != nil {
		t.Fatalf("DialV2: %v", err)
	}
	defer cl.Close()

	// Signed control opcode with Seq==0 must be rejected locally.
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	badCtrl := wire.NewV2PolicySet(0, 0, k0, k1, 1, 0x06, false, 8, 80, 0)
	if _, err := cl.Exchange(badCtrl); err == nil {
		t.Fatalf("expected error for Seq==0 on signed control opcode")
	}

	rep, err := cl.ExchangeContext(context.Background(), wire.NewV2Ping(cl.NextSeq(), 0))
	if err != nil {
		t.Fatalf("ExchangeContext ping: %v", err)
	}
	if rep.Frame.Ack != 1 || rep.Frame.Opcode != (wire.V2OpPing|wire.V2OpRespBit) {
		t.Fatalf("unexpected v2 reply: %+v", rep.Frame)
	}

	// Cancelled context returns immediately.
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if _, err := cl.ExchangeContext(cCtx, wire.NewV2Ping(cl.NextSeq(), 0)); err == nil {
		t.Fatalf("expected error on cancelled context")
	}
	_ = pc.Close()
	<-done
}
