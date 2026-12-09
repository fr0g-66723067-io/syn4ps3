//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

const (
	xdpDrop = 1
	xdpPass = 2
	xdpTx   = 3
)

func buildEthIPv4UDPPacket(srcMAC, dstMAC [6]byte, srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	ipLen := 20 + 8 + len(payload)
	pkt := make([]byte, 14+ipLen)

	// Ethernet header
	copy(pkt[0:6], dstMAC[:])
	copy(pkt[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800) // ETH_P_IP

	// IPv4 header
	ip := pkt[14:34]
	ip[0] = 0x45 // version=4, ihl=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17 // IPPROTO_UDP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip))

	// UDP header
	udp := pkt[34:42]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(pkt[42:], payload)
	binary.BigEndian.PutUint16(udp[6:8], udpChecksum(ip[12:16], ip[16:20], pkt[34:]))
	return pkt
}

func checksum16(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(srcIP, dstIP, udpAndPayload []byte) uint16 {
	pseudo := make([]byte, 12+len(udpAndPayload))
	copy(pseudo[0:4], srcIP)
	copy(pseudo[4:8], dstIP)
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udpAndPayload)))
	copy(pseudo[12:], udpAndPayload)
	cs := checksum16(pseudo)
	if cs == 0 {
		return 0xFFFF
	}
	return cs
}

func TestXDPProgTestRun(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping kernel BPF_PROG_TEST_RUN test (requires root/CAP_BPF)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	var objs xdpnnObjects
	if err := loadXdpnnObjects(&objs, nil); err != nil {
		t.Fatalf("loadXdpnnObjects: %v", err)
	}
	defer objs.Close()

	m1, err := nn.LoadJSON("../../testdata/weights_default.json")
	if err != nil {
		t.Fatalf("LoadJSON default: %v", err)
	}
	m2, err := nn.LoadJSON("../../testdata/weights_alt.json")
	if err != nil {
		t.Fatalf("LoadJSON alt: %v", err)
	}
	if err := initModelMaps(objs.ModelMap, objs.ActiveMap, m1, true); err != nil {
		t.Fatalf("initModelMaps: %v", err)
	}
	zero := uint32(0)
	bm1 := modelToBPF(m1)
	if err := objs.OffloadModelMap.Update(&zero, &bm1, 0); err != nil {
		t.Fatalf("populate OffloadModelMap: %v", err)
	}

	srcMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	srcIP := net.IPv4(10, 99, 0, 1)
	dstIP := net.IPv4(10, 99, 0, 2)

	// 1. Non-IPv4 (ARP) -> XDP_PASS
	arp := make([]byte, 64)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	ret, _, err := objs.XdpNnProg.Test(arp)
	if err != nil || ret != xdpPass {
		t.Fatalf("ARP packet: got ret=%d err=%v, want XDP_PASS (%d)", ret, err, xdpPass)
	}

	// 2. Wrong UDP port -> XDP_PASS
	inVec := [wire.PayloadLen]int8{10, 20, 30, 40, 50, 60, 70, 80, 15, 25, 35, 45, 55, 65, 75, 85}
	wrongPortPkt := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 40001, 8888, wire.NewRequest(1, inVec).MarshalBinary())
	ret, _, err = objs.XdpNnProg.Test(wrongPortPkt)
	if err != nil || ret != xdpPass {
		t.Fatalf("wrong port: got ret=%d err=%v, want XDP_PASS", ret, err)
	}

	// 3. Valid request -> XDP_TX, valid headers, valid IPv4 & UDP checksums, bit-exact MLP output
	pkt1 := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 40001, wire.DefaultPort, wire.NewRequest(1, inVec).MarshalBinary())
	ret, outPkt, err := objs.XdpNnProg.Test(pkt1)
	if err != nil || ret != xdpTx {
		t.Fatalf("valid req: got ret=%d err=%v, want XDP_TX (%d)", ret, err, xdpTx)
	}
	if len(outPkt) != len(pkt1) {
		t.Fatalf("reply length mismatch: got %d, want %d", len(outPkt), len(pkt1))
	}
	// Verify swapped MACs, IPs, ports
	if string(outPkt[0:6]) != string(srcMAC[:]) || string(outPkt[6:12]) != string(dstMAC[:]) {
		t.Fatalf("MAC headers were not swapped")
	}
	if !net.IP(outPkt[26:30]).Equal(dstIP) || !net.IP(outPkt[30:34]).Equal(srcIP) {
		t.Fatalf("IPv4 addresses were not swapped")
	}
	if binary.BigEndian.Uint16(outPkt[34:36]) != wire.DefaultPort || binary.BigEndian.Uint16(outPkt[36:38]) != 40001 {
		t.Fatalf("UDP ports were not swapped")
	}
	// Verify IPv4 checksum (sum of header including checksum == 0xFFFF -> checksum16 == 0)
	if cs := checksum16(outPkt[14:34]); cs != 0 {
		t.Fatalf("invalid IPv4 checksum in XDP_TX reply: residual=0x%04x", cs)
	}
	// Verify full UDP checksum (including odd 29-byte payload)
	udpCopy := append([]byte(nil), outPkt[34:]...)
	gotUDPCS := binary.BigEndian.Uint16(udpCopy[6:8])
	udpCopy[6], udpCopy[7] = 0, 0
	wantUDPCS := udpChecksum(outPkt[26:30], outPkt[30:34], udpCopy)
	if gotUDPCS != wantUDPCS {
		t.Fatalf("invalid UDP checksum in XDP_TX reply: got 0x%04x, want 0x%04x", gotUDPCS, wantUDPCS)
	}

	resp, err := wire.UnmarshalBinary(outPkt[42:])
	if err != nil {
		t.Fatalf("UnmarshalBinary reply: %v", err)
	}
	want1 := m1.Forward(inVec)
	if resp.Ack != 1 || resp.Flags != wire.FlagResp || resp.Result() != want1 {
		t.Fatalf("unexpected reply: %+v wantOut=%v", resp, want1)
	}

	// 4. Independent socket on same IPv4 (port 40002) with seq=1 must NOT collide with port 40001
	pktPort2 := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 40002, wire.DefaultPort, wire.NewRequest(1, [wire.PayloadLen]int8{}).MarshalBinary())
	ret, outPkt2, err := objs.XdpNnProg.Test(pktPort2)
	if err != nil || ret != xdpTx {
		t.Fatalf("second socket seq=1: got ret=%d err=%v, want XDP_TX", ret, err)
	}
	resp2, err := wire.UnmarshalBinary(outPkt2[42:])
	if err != nil || resp2.Result() != m1.Forward([wire.PayloadLen]int8{}) {
		t.Fatalf("second socket output mismatch: %+v err=%v", resp2, err)
	}

	// 5. RFC 1982 32-bit sequence wraparound on port 40003: 0xFFFFFFFE -> 0xFFFFFFFF -> 1 accepted; 0xFFFFFFFF after 1 dropped!
	for _, seq := range []uint32{0xFFFFFFFE, 0xFFFFFFFF, 1} {
		pktW := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 40003, wire.DefaultPort, wire.NewRequest(seq, inVec).MarshalBinary())
		ret, _, err := objs.XdpNnProg.Test(pktW)
		if err != nil || ret != xdpTx {
			t.Fatalf("wraparound seq=0x%08x: got ret=%d err=%v, want XDP_TX", seq, ret, err)
		}
	}
	staleWrap := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 40003, wire.DefaultPort, wire.NewRequest(0xFFFFFFFF, inVec).MarshalBinary())
	ret, _, err = objs.XdpNnProg.Test(staleWrap)
	if err != nil || ret != xdpDrop {
		t.Fatalf("stale wraparound seq=0xFFFFFFFF after 1: got ret=%d err=%v, want XDP_DROP (%d)", ret, err, xdpDrop)
	}

	// 6. Atomic double-buffered swap: slot 0 -> 1 -> 0
	newSlot, err := atomicSwapModel(objs.ModelMap, objs.ActiveMap, m2)
	if err != nil || newSlot != 1 {
		t.Fatalf("atomicSwapModel -> slot 1: slot=%d err=%v", newSlot, err)
	}
	pktSwap := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 40001, wire.DefaultPort, wire.NewRequest(2, inVec).MarshalBinary())
	ret, outSwap, err := objs.XdpNnProg.Test(pktSwap)
	if err != nil || ret != xdpTx {
		t.Fatalf("post-swap req: got ret=%d err=%v, want XDP_TX", ret, err)
	}
	respSwap, err := wire.UnmarshalBinary(outSwap[42:])
	want2 := m2.Forward(inVec)
	if err != nil || respSwap.Result() != want2 {
		t.Fatalf("post-swap mismatch: got %v want %v", respSwap.Result(), want2)
	}
	slotBack, err := atomicSwapModel(objs.ModelMap, objs.ActiveMap, m1)
	if err != nil || slotBack != 0 {
		t.Fatalf("atomicSwapModel -> slot 0: slot=%d err=%v", slotBack, err)
	}

	// 7. Verify hardware-offloadable program (xdp_nn_offload_prog) returns bit-exact XDP_TX
	pktOff := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 40004, wire.DefaultPort, wire.NewRequest(9, inVec).MarshalBinary())
	ret, outOff, err := objs.XdpNnOffloadProg.Test(pktOff)
	if err != nil || ret != xdpTx {
		t.Fatalf("offload prog: got ret=%d err=%v, want XDP_TX", ret, err)
	}
	respOff, err := wire.UnmarshalBinary(outOff[42:])
	if err != nil || respOff.Result() != want1 || respOff.Ack != 9 {
		t.Fatalf("offload prog output mismatch: %+v want=%v err=%v", respOff, want1, err)
	}

	// 8. Verify BPF_MAP_TYPE_RINGBUF asynchronously captured events from above runs
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var events []Event
	err = WatchEventsMap(ctx, objs.EventsRb, func(ev Event) bool {
		events = append(events, ev)
		return len(events) < 7
	})
	if err != nil {
		t.Fatalf("WatchEventsMap: %v", err)
	}
	if len(events) < 7 {
		t.Fatalf("expected >=7 ringbuf telemetry events, got %d", len(events))
	}
	sawDrop := false
	sawSlot1 := false
	for _, ev := range events {
		if ev.Action == ActionDropDup {
			sawDrop = true
		}
		if ev.ActiveSlot == 1 && ev.Output == want2 {
			sawSlot1 = true
		}
	}
	if !sawDrop || !sawSlot1 {
		t.Fatalf("ringbuf telemetry missing expected events: sawDrop=%v sawSlot1=%v events=%+v", sawDrop, sawSlot1, events)
	}

	// 9. Verify CO-RE BTF + kernel verifier proof bounds across all 6 programs
	vrep, err := VerifyAll()
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	if len(vrep.Programs) != 6 || !vrep.HasBTF || !vrep.HasBTFExt {
		t.Fatalf("unexpected VerifyAll report: %+v", vrep)
	}
}
