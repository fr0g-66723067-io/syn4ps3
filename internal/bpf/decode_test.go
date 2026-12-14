package bpf

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestDecodeEventAndShortBuffer(t *testing.T) {
	if _, err := DecodeEvent(make([]byte, synEventSize-1)); err == nil {
		t.Fatalf("expected error on short v1 event")
	}
	raw := make([]byte, synEventSize)
	binary.NativeEndian.PutUint64(raw[0:8], 123456789)
	copy(raw[8:12], []byte{10, 99, 0, 1})
	binary.NativeEndian.PutUint32(raw[12:16], 42)
	binary.NativeEndian.PutUint32(raw[16:20], 7)
	binary.BigEndian.PutUint16(raw[20:22], 5555)
	raw[22] = ActionChainFwd
	raw[23] = 1
	raw[24], raw[25], raw[26], raw[27] = 1, 2, 3, 4
	raw[28] = 2

	ev, err := DecodeEvent(raw)
	if err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
	if ev.TimestampNS != 123456789 || ev.SrcIP != "10.99.0.1" || ev.SrcPort != 5555 ||
		ev.Seq != 42 || ev.IngressIfindex != 7 || ev.ActionName != "chain_fwd" || ev.PredClass != 2 {
		t.Fatalf("unexpected decoded v1 event: %+v", ev)
	}
}

func TestDecodeV2EventAndAction12(t *testing.T) {
	if _, err := DecodeV2Event(make([]byte, v2EventSize-1)); err == nil {
		t.Fatalf("expected error on short v2 event")
	}
	raw := make([]byte, v2EventSize)
	binary.NativeEndian.PutUint64(raw[0:8], 999)
	copy(raw[8:12], []byte{10, 99, 5, 2})
	binary.NativeEndian.PutUint32(raw[12:16], 77)
	binary.BigEndian.PutUint16(raw[16:18], 9998)
	raw[18] = 12 // V2_ACT_XDP_FORWARD
	raw[19] = wire.V2OpSwarmForward
	raw[20] = 1
	raw[21] = 1
	raw[22] = 3
	raw[23] = 240
	raw[24] = 12

	ev, err := DecodeV2Event(raw)
	if err != nil {
		t.Fatalf("DecodeV2Event: %v", err)
	}
	if ev.ActionName != "xdp_forward" || ev.SrcIP != "10.99.5.2" || ev.SrcPort != 9998 || ev.Confidence != 240 || ev.Logits[0] != 12 {
		t.Fatalf("unexpected v2 event: %+v", ev)
	}
}

func TestDecodeSwarmEventAndFwdFallback(t *testing.T) {
	if _, err := DecodeSwarmEvent(make([]byte, v2SwarmEventSize-1)); err == nil {
		t.Fatalf("expected error on short swarm event")
	}
	raw := make([]byte, v2SwarmEventSize)
	binary.NativeEndian.PutUint64(raw[0:8], 555)
	copy(raw[8:12], []byte{10, 0, 0, 1})
	binary.NativeEndian.PutUint32(raw[12:16], 11)
	binary.NativeEndian.PutUint32(raw[16:20], 22)
	binary.BigEndian.PutUint16(raw[20:22], 4000)
	binary.NativeEndian.PutUint16(raw[22:24], 5000)
	binary.NativeEndian.PutUint16(raw[28:30], 9999) // exceeds SwarmOperandMax -> must clamp
	copy(raw[40:44], []byte("test"))

	sev, err := DecodeSwarmEvent(raw)
	if err != nil {
		t.Fatalf("DecodeSwarmEvent: %v", err)
	}
	if int(sev.OperandLen) != wire.SwarmOperandMax || len(sev.Operand) != wire.SwarmOperandMax || string(sev.Operand[:4]) != "test" {
		t.Fatalf("unexpected clamped swarm event: len=%d", sev.OperandLen)
	}

	if _, err := DecodeFwdFallback(make([]byte, v2FwdFallbackSize-1)); err == nil {
		t.Fatalf("expected error on short fwd fallback")
	}
	fraw := make([]byte, v2FwdFallbackSize)
	copy(fraw[0:4], []byte{10, 99, 8, 2})
	binary.BigEndian.PutUint16(fraw[4:6], 9998)
	fraw[6] = 1
	fraw[7] = 7
	fraw[8] = 0 // IPv4
	fraw[28] = 0x53
	fev, err := DecodeFwdFallback(fraw)
	if err != nil {
		t.Fatalf("DecodeFwdFallback IPv4: %v", err)
	}
	if fev.DstIP.String() != "10.99.8.2" || fev.DstPort != 9998 || fev.Hop != 1 || len(fev.Frame) != wire.V2FrameSize || fev.Frame[0] != 0x53 {
		t.Fatalf("unexpected IPv4 fwd fallback: %+v", fev)
	}

	fraw6 := make([]byte, v2FwdFallbackSize)
	binary.BigEndian.PutUint16(fraw6[4:6], 9998)
	fraw6[6] = 2
	fraw6[7] = 7
	fraw6[8] = 1 // IPv6
	copy(fraw6[12:28], net.ParseIP("fd00:5359:4e35::9").To16())
	fraw6[28] = 0x59
	fev6, err := DecodeFwdFallback(fraw6)
	if err != nil {
		t.Fatalf("DecodeFwdFallback IPv6: %v", err)
	}
	if !fev6.DstIP.Equal(net.ParseIP("fd00:5359:4e35::9")) || fev6.DstPort != 9998 || fev6.Hop != 2 || fev6.Frame[0] != 0x59 {
		t.Fatalf("unexpected IPv6 fwd fallback: %+v", fev6)
	}
}

func TestVerifyStaticELFAll14Programs(t *testing.T) {
	r1, err := VerifyAll()
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	r2, err := VerifyV2All()
	if err != nil {
		t.Fatalf("VerifyV2All: %v", err)
	}
	r3, err := VerifyPluginsAll()
	if err != nil {
		t.Fatalf("VerifyPluginsAll: %v", err)
	}
	total := len(r1.Programs) + len(r2.Programs) + len(r3.Programs)
	if total != 14 {
		t.Fatalf("expected 14 embedded eBPF programs (6+4+4), got %d (%d+%d+%d)",
			total, len(r1.Programs), len(r2.Programs), len(r3.Programs))
	}
	for _, rep := range []VerifyReport{r1, r2, r3} {
		if !rep.HasBTF || !rep.HasBTFExt || rep.BTFBytes == 0 || rep.BTFExtBytes == 0 {
			t.Fatalf("missing CO-RE BTF metadata: %+v", rep)
		}
		for _, p := range rep.Programs {
			if p.BytecodeInsns <= 0 || p.FloatOps != 0 {
				t.Fatalf("invalid program audit: %+v", p)
			}
		}
	}
}
