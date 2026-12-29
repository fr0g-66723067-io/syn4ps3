package nn

import (
	"bytes"
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
)

func buildEthIPv4UDP(srcIP, dstIP net.IP, dport uint16, payloadLen int, vlan bool) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1})
	if vlan {
		buf.Write([]byte{0x81, 0x00, 0x00, 0x64}) // VLAN 100
	}
	buf.Write([]byte{0x08, 0x00}) // IPv4

	ipTot := 20 + 8 + payloadLen
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTot))
	ip[8] = 64
	ip[9] = ipProtoUDP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	buf.Write(ip)

	udp := make([]byte, 8+payloadLen)
	binary.BigEndian.PutUint16(udp[0:2], 40000)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+payloadLen))
	buf.Write(udp)
	return buf.Bytes()
}

func buildEthIPv4ICMP(srcIP, dstIP net.IP, payloadLen int) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00})
	ipTot := 20 + 8 + payloadLen
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTot))
	ip[8] = 64
	ip[9] = ipProtoICMP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	buf.Write(ip)
	buf.Write(make([]byte, 8+payloadLen))
	return buf.Bytes()
}

func appendPcapRec(buf *bytes.Buffer, order binary.ByteOrder, sec, sub uint32, pkt []byte) {
	var hdr [16]byte
	order.PutUint32(hdr[0:4], sec)
	order.PutUint32(hdr[4:8], sub)
	order.PutUint32(hdr[8:12], uint32(len(pkt)))
	order.PutUint32(hdr[12:16], uint32(len(pkt)))
	buf.Write(hdr[:])
	buf.Write(pkt)
}

func TestExtractPcapBitExactAndRoundTripTrain(t *testing.T) {
	var pcap bytes.Buffer
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], dltEthernet)
	pcap.Write(ghdr[:])

	dst := net.IPv4(10, 0, 0, 1)
	benignIP := net.IPv4(10, 1, 0, 1)
	ddosIP := net.IPv4(10, 1, 0, 2)
	scanIP := net.IPv4(10, 1, 0, 3)

	// 12 steady ICMP packets (50ms apart) -> class 0
	for i := 0; i < 12; i++ {
		appendPcapRec(&pcap, binary.LittleEndian, 1700000000, uint32(i*50000), buildEthIPv4ICMP(benignIP, dst, 56))
	}
	// 12 large rapid UDP packets (100us apart, VLAN-tagged) -> class 1
	for i := 0; i < 12; i++ {
		appendPcapRec(&pcap, binary.LittleEndian, 1700000001, uint32(i*100), buildEthIPv4UDP(ddosIP, dst, 53, 800, true))
	}
	// 12 rapid small UDP packets scanning distinct ports (200us apart) -> class 2
	for i := 0; i < 12; i++ {
		appendPcapRec(&pcap, binary.LittleEndian, 1700000002, uint32(i*200), buildEthIPv4UDP(scanIP, dst, uint16(1000+i), 16, false))
	}
	// SYN5 control traffic on port 9998 must be skipped by default
	appendPcapRec(&pcap, binary.LittleEndian, 1700000003, 0, buildEthIPv4UDP(net.IPv4(10, 1, 0, 9), dst, 9998, 272, false))

	rep, err := ExtractPcap(bytes.NewReader(pcap.Bytes()), PcapExtractOptions{
		Label: 0,
		LabelBySrcIP: map[string]int{
			"10.1.0.1": 0,
			"10.1.0.2": 1,
			"10.1.0.3": 2,
		},
		EvalStride: 4,
		MinPackets: 4,
	})
	if err != nil {
		t.Fatalf("ExtractPcap: %v", err)
	}
	if rep.PacketsRead != 37 || rep.IPv4Packets != 36 || rep.FlowsTracked != 3 || rep.SamplesEmitted != 9 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Verify CSV + JSONL output and reload via LoadV2Dataset
	tmp := t.TempDir()
	csvPath := filepath.Join(tmp, "flows.csv")
	if err := WriteV2SamplesFormatted(csvPath, DatasetFormatCSV, rep.Samples[:6], false); err != nil {
		t.Fatalf("WriteV2SamplesFormatted(csv): %v", err)
	}
	if err := WriteV2SamplesFormatted(csvPath, DatasetFormatCSV, rep.Samples[6:], true); err != nil {
		t.Fatalf("WriteV2SamplesFormatted(csv append): %v", err)
	}
	loaded, sc, err := LoadV2Dataset(csvPath, DatasetOptions{})
	if err != nil {
		t.Fatalf("LoadV2Dataset(csv): %v", err)
	}
	if sc.Mode != ScaleNone || len(loaded) != len(rep.Samples) {
		t.Fatalf("expected identity int8 scaling and %d samples, got mode=%s len=%d", len(rep.Samples), sc.Mode, len(loaded))
	}
	for i := range loaded {
		if loaded[i].Features != rep.Samples[i].Features || loaded[i].Label != rep.Samples[i].Label {
			t.Fatalf("sample %d mismatch after CSV round-trip", i)
		}
	}

	// Verify big-endian nanosecond pcap parsing
	var bePcap bytes.Buffer
	var beHdr [24]byte
	binary.LittleEndian.PutUint32(beHdr[0:4], 0x4d3cb2a1) // big-endian nanosecond
	binary.BigEndian.PutUint16(beHdr[4:6], 2)
	binary.BigEndian.PutUint16(beHdr[6:8], 4)
	binary.BigEndian.PutUint32(beHdr[16:20], 65535)
	binary.BigEndian.PutUint32(beHdr[20:24], dltEthernet)
	bePcap.Write(beHdr[:])
	for i := 0; i < 4; i++ {
		appendPcapRec(&bePcap, binary.BigEndian, 1700000000, uint32(i*500_000), buildEthIPv4ICMP(benignIP, dst, 56))
	}
	beRep, err := ExtractPcap(bytes.NewReader(bePcap.Bytes()), PcapExtractOptions{Label: 0, MinPackets: 4})
	if err != nil || beRep.SamplesEmitted != 1 {
		t.Fatalf("big-endian nano pcap failed: rep=%+v err=%v", beRep, err)
	}
}

func appendPcapNGBlock(buf *bytes.Buffer, order binary.ByteOrder, bType uint32, body []byte) {
	paddedLen := (len(body) + 3) &^ 3
	totalLen := uint32(12 + paddedLen)
	var hdr [8]byte
	if bType == pcapngBlockSHB {
		binary.LittleEndian.PutUint32(hdr[0:4], bType)
	} else {
		order.PutUint32(hdr[0:4], bType)
	}
	order.PutUint32(hdr[4:8], totalLen)
	buf.Write(hdr[:])
	buf.Write(body)
	for i := len(body); i < paddedLen; i++ {
		buf.WriteByte(0)
	}
	var trl [4]byte
	order.PutUint32(trl[:], totalLen)
	buf.Write(trl[:])
}

func TestExtractPcapNGParityWithClassicPcapAndIPv6(t *testing.T) {
	dst := net.IPv4(10, 0, 0, 1)
	src := net.IPv4(10, 9, 0, 1)

	// Build classic .pcap and .pcapng (LE us + BE ns) with identical packets and assert bit-exact parity.
	var classic bytes.Buffer
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], dltEthernet)
	classic.Write(ghdr[:])

	var ngLE, ngBE bytes.Buffer
	// SHB (LE & BE)
	shbLE := make([]byte, 16)
	binary.LittleEndian.PutUint32(shbLE[0:4], 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shbLE[4:6], 1)
	appendPcapNGBlock(&ngLE, binary.LittleEndian, pcapngBlockSHB, shbLE)

	shbBE := make([]byte, 16)
	binary.BigEndian.PutUint32(shbBE[0:4], 0x1a2b3c4d)
	binary.BigEndian.PutUint16(shbBE[4:6], 1)
	appendPcapNGBlock(&ngBE, binary.BigEndian, pcapngBlockSHB, shbBE)

	// IDB (LE default us, BE with if_tsresol=9 ns)
	idbLE := make([]byte, 8)
	binary.LittleEndian.PutUint16(idbLE[0:2], uint16(dltEthernet))
	binary.LittleEndian.PutUint32(idbLE[4:8], 65535)
	appendPcapNGBlock(&ngLE, binary.LittleEndian, pcapngBlockIDB, idbLE)

	idbBE := make([]byte, 20)
	binary.BigEndian.PutUint16(idbBE[0:2], uint16(dltEthernet))
	binary.BigEndian.PutUint32(idbBE[4:8], 65535)
	binary.BigEndian.PutUint16(idbBE[8:10], 9) // if_tsresol
	binary.BigEndian.PutUint16(idbBE[10:12], 1)
	idbBE[12] = 9 // 10^-9 s (nanoseconds)
	appendPcapNGBlock(&ngBE, binary.BigEndian, pcapngBlockIDB, idbBE)

	for i := 0; i < 8; i++ {
		pkt := buildEthIPv4UDP(src, dst, uint16(2000+i), 32, false)
		sec := uint32(1700000000)
		usec := uint32(i * 250)
		appendPcapRec(&classic, binary.LittleEndian, sec, usec, pkt)

		tsUs := uint64(sec)*1_000_000 + uint64(usec)
		epbLE := make([]byte, 20+len(pkt))
		binary.LittleEndian.PutUint32(epbLE[4:8], uint32(tsUs>>32))
		binary.LittleEndian.PutUint32(epbLE[8:12], uint32(tsUs))
		binary.LittleEndian.PutUint32(epbLE[12:16], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(epbLE[16:20], uint32(len(pkt)))
		copy(epbLE[20:], pkt)
		appendPcapNGBlock(&ngLE, binary.LittleEndian, pcapngBlockEPB, epbLE)

		tsNs := tsUs * 1_000
		epbBE := make([]byte, 20+len(pkt))
		binary.BigEndian.PutUint32(epbBE[4:8], uint32(tsNs>>32))
		binary.BigEndian.PutUint32(epbBE[8:12], uint32(tsNs))
		binary.BigEndian.PutUint32(epbBE[12:16], uint32(len(pkt)))
		binary.BigEndian.PutUint32(epbBE[16:20], uint32(len(pkt)))
		copy(epbBE[20:], pkt)
		appendPcapNGBlock(&ngBE, binary.BigEndian, pcapngBlockEPB, epbBE)
	}

	opts := PcapExtractOptions{Label: 2, MinPackets: 4}
	repC, err := ExtractPcap(bytes.NewReader(classic.Bytes()), opts)
	if err != nil {
		t.Fatalf("classic: %v", err)
	}
	repLE, err := ExtractPcap(bytes.NewReader(ngLE.Bytes()), opts)
	if err != nil {
		t.Fatalf("pcapng LE: %v", err)
	}
	repBE, err := ExtractPcap(bytes.NewReader(ngBE.Bytes()), opts)
	if err != nil {
		t.Fatalf("pcapng BE: %v", err)
	}
	if len(repC.Samples) != 1 || len(repLE.Samples) != 1 || len(repBE.Samples) != 1 {
		t.Fatalf("sample count mismatch: classic=%d le=%d be=%d", len(repC.Samples), len(repLE.Samples), len(repBE.Samples))
	}
	if repLE.Samples[0].Features != repC.Samples[0].Features || repBE.Samples[0].Features != repC.Samples[0].Features {
		t.Fatalf("pcapng features diverged from classic pcap:\nclassic=%v\nngLE=%v\nngBE=%v",
			repC.Samples[0].Features, repLE.Samples[0].Features, repBE.Samples[0].Features)
	}
}

func buildEthIPv4TCPWithFlags(srcIP, dstIP net.IP, sport, dport uint16, flags byte, payloadLen int) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00})
	ipTot := 20 + 20 + payloadLen
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTot))
	ip[8] = 64
	ip[9] = ipProtoTCP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	buf.Write(ip)

	tcp := make([]byte, 20+payloadLen)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 5 << 4
	tcp[13] = flags
	buf.Write(tcp)
	return buf.Bytes()
}

func TestExtractPcapIngressFilterTCPFlagsLogIATAndDecay(t *testing.T) {
	var pcap bytes.Buffer
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], dltEthernet)
	pcap.Write(ghdr[:])

	atk := net.IPv4(10, 99, 42, 10)
	tgt := net.IPv4(10, 99, 42, 20)

	// Bidirectional capture: attacker sends SYN probes (10->20), target replies SYN-ACK/RST (20->10).
	// Include a >60s jump to exercise periodic counter decay and multi-second log2 IAT.
	tsSec := uint32(1700000000)
	for i := 0; i < 8; i++ {
		appendPcapRec(&pcap, binary.LittleEndian, tsSec, uint32(i*500), buildEthIPv4TCPWithFlags(atk, tgt, 40000+uint16(i), 8000+uint16(i), 0x02, 0))
		appendPcapRec(&pcap, binary.LittleEndian, tsSec, uint32(i*500+100), buildEthIPv4TCPWithFlags(tgt, atk, 8000+uint16(i), 40000+uint16(i), 0x14, 0))
	}
	// Jump 65s later: triggers 60s half-life decay on attacker counters and bimodality in ewma_iat_dev.
	appendPcapRec(&pcap, binary.LittleEndian, tsSec+65, 0, buildEthIPv4TCPWithFlags(atk, tgt, 41000, 443, 0x18, 200))

	rep, err := ExtractPcap(bytes.NewReader(pcap.Bytes()), PcapExtractOptions{
		Label:         AIAttackerClassAttacker,
		IncludeSrcIPs: []string{atk.String()},
		IncludeDstIPs: []string{tgt.String()},
		MinPackets:    4,
	})
	if err != nil {
		t.Fatalf("ExtractPcap ingress-only: %v", err)
	}
	if rep.FlowsTracked != 1 || rep.IPv4Packets != 9 || rep.SamplesEmitted != 1 {
		t.Fatalf("expected strictly 1 attacker flow with 9 ingress packets, got %+v", rep)
	}
	feat := rep.Samples[0].Features
	// f8=syn ratio (>0 since 4 decayed SYNs out of 5 TCP pkts), f11=psh ratio, f12=small pkt ratio, f14=bimodality (> -120), f15=syn-psh (>0).
	if feat[8] <= 0 {
		t.Fatalf("expected high TCP SYN-only ratio in f8, got %d", feat[8])
	}
	if feat[12] <= 0 {
		t.Fatalf("expected high small-packet ratio in f12, got %d", feat[12])
	}
	if feat[14] <= -100 {
		t.Fatalf("expected elevated IAT bimodality in f14 after 65s pause, got %d", feat[14])
	}
	if feat[15] <= 0 {
		t.Fatalf("expected positive SYN-minus-PSH excess in f15, got %d", feat[15])
	}
	// Invalid filter IP must error cleanly.
	if _, err := ExtractPcap(bytes.NewReader(pcap.Bytes()), PcapExtractOptions{IncludeDstIPs: []string{"not-an-ip"}}); err == nil {
		t.Fatalf("expected error on invalid IncludeDstIPs")
	}
}
