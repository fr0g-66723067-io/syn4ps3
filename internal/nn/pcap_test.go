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
