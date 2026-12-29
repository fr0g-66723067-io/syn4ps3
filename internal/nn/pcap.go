package nn

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxPcapBytes caps single PCAP/PCAPNG file reads by default (1 GiB).
	// Callers can override or disable this cap via PcapExtractOptions.MaxBytes.
	MaxPcapBytes int64  = 1024 * 1024 * 1024
	maxPcapRec   uint32 = 16 * 1024 * 1024

	dltEthernet  uint32 = 1
	dltRaw       uint32 = 101
	dltLinuxSLL  uint32 = 113
	dltLinuxSLL2 uint32 = 276

	pcapngBlockSHB uint32 = 0x0a0d0d0a
	pcapngBlockIDB uint32 = 0x00000001
	pcapngBlockSPB uint32 = 0x00000003
	pcapngBlockEPB uint32 = 0x00000006

	ipProtoICMP   = 1
	ipProtoTCP    = 6
	ipProtoUDP    = 17
	ipProtoICMPv6 = 58

	v2FlowDecayNS uint64 = 60 * 1_000_000_000
)

// PcapExtractOptions configures offline extraction of 64-D v2 flow features from classic
// libpcap (.pcap) or PCAP Next Generation (.pcapng) captures using the exact EWMA and
// rolling-window math of bpf/xdp_v2.c.
type PcapExtractOptions struct {
	// Label assigns the default class index (0..7) for extracted samples.
	Label int
	// LabelBySrcIP optionally overrides the class index for specific IPv4/IPv6 source addresses.
	LabelBySrcIP map[string]int
	// IncludeSrcIPs optionally restricts ingestion strictly to packets whose source IP matches
	// one of these IPv4/IPv6 addresses (e.g. ingress-only attacker filtering on bidirectional pcaps).
	IncludeSrcIPs []string
	// IncludeDstIPs optionally restricts ingestion strictly to packets whose destination IP matches
	// one of these IPv4/IPv6 addresses (e.g. target-ingress filtering: dst host 10.99.42.20).
	IncludeDstIPs []string
	// EvalStride emits a sample every EvalStride packets per flow once pkt_count >= MinPackets,
	// mirroring XDP's eval_stride. When 0, emits one final snapshot per flow after EOF.
	EvalStride uint64
	// MinPackets skips flows with fewer than MinPackets packets (default 1).
	MinPackets uint64
	// MaxSamples caps emitted samples (0 = unlimited).
	MaxSamples int
	// IncludeSyn5 includes UDP port 9998 ("SYN5") frames in flow tracking (default false,
	// matching xdp_v2_entry which excludes its own control port from v2_flow_map).
	IncludeSyn5 bool
	// MaxBytes caps PCAP file reads in ExtractPcapFile.
	// Zero uses MaxPcapBytes (1 GiB); negative values disable the size cap.
	MaxBytes int64
}

// PcapExtractReport summarizes an offline PCAP/PCAPNG feature-extraction pass.
type PcapExtractReport struct {
	PacketsRead    uint64     `json:"packets_read"`
	IPv4Packets    uint64     `json:"ipv4_packets"`
	IPv6Packets    uint64     `json:"ipv6_packets,omitempty"`
	FlowsTracked   int        `json:"flows_tracked"`
	SamplesEmitted int        `json:"samples_emitted"`
	Samples        []V2Sample `json:"-"`
}

type liveFlowTracker struct {
	key         [16]byte
	isV6        bool
	lastTSNS    uint64
	lastDecayNS uint64
	lastPort    uint16
	histIdx     uint8
	state       FlowSampleState
}

type pcapFlowExtractor struct {
	opts      PcapExtractOptions
	minPkts   uint64
	srcFilter map[[16]byte]bool
	dstFilter map[[16]byte]bool
	rep       PcapExtractReport
	flows     map[[16]byte]*liveFlowTracker
	flowOrder [][16]byte
}

func ipSliceToFilterSet(ips []string) (map[[16]byte]bool, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	out := make(map[[16]byte]bool, len(ips))
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		parsed := net.ParseIP(s)
		if parsed == nil {
			return nil, fmt.Errorf("invalid IP filter %q", raw)
		}
		var k [16]byte
		if v4 := parsed.To4(); v4 != nil {
			copy(k[:4], v4)
		} else {
			copy(k[:16], parsed.To16())
		}
		out[k] = true
	}
	return out, nil
}

func newPcapFlowExtractor(opts PcapExtractOptions) *pcapFlowExtractor {
	minPkts := opts.MinPackets
	if minPkts == 0 {
		minPkts = 1
	}
	srcF, _ := ipSliceToFilterSet(opts.IncludeSrcIPs)
	dstF, _ := ipSliceToFilterSet(opts.IncludeDstIPs)
	return &pcapFlowExtractor{
		opts:      opts,
		minPkts:   minPkts,
		srcFilter: srcF,
		dstFilter: dstF,
		flows:     make(map[[16]byte]*liveFlowTracker),
	}
}

func (e *pcapFlowExtractor) labelFor(tr *liveFlowTracker) int {
	if len(e.opts.LabelBySrcIP) > 0 {
		var ipStr string
		if tr.isV6 {
			ipStr = net.IP(tr.key[:]).String()
		} else {
			ipStr = net.IP(tr.key[:4]).String()
		}
		if lbl, ok := e.opts.LabelBySrcIP[ipStr]; ok {
			return lbl
		}
	}
	return e.opts.Label
}

func (e *pcapFlowExtractor) ingestPacket(linkType uint32, tsNS uint64, pkt []byte) {
	e.rep.PacketsRead++
	l3, isV6, ok := stripLinkLayerIP(linkType, pkt)
	if !ok {
		return
	}

	var srcKey, dstKey [16]byte
	var totLen uint32
	var proto byte
	var dport uint16
	var tcpFlags byte

	if !isV6 {
		if len(l3) < 20 || (l3[0]>>4) != 4 {
			return
		}
		ihl := int(l3[0]&0x0F) * 4
		if ihl < 20 || ihl > len(l3) {
			return
		}
		totLen = uint32(binary.BigEndian.Uint16(l3[2:4]))
		if totLen > uint32(len(l3)) {
			totLen = uint32(len(l3))
		}
		proto = l3[9]
		fragOff := binary.BigEndian.Uint16(l3[6:8]) & 0x1FFF
		if fragOff == 0 {
			if proto == ipProtoUDP && len(l3) >= ihl+8 {
				dport = binary.BigEndian.Uint16(l3[ihl+2 : ihl+4])
			} else if proto == ipProtoTCP && len(l3) >= ihl+20 {
				dport = binary.BigEndian.Uint16(l3[ihl+2 : ihl+4])
				tcpFlags = l3[ihl+13]
			}
		}
		if !e.opts.IncludeSyn5 && proto == ipProtoUDP && dport == 9998 {
			return
		}
		copy(srcKey[:4], l3[12:16])
		copy(dstKey[:4], l3[16:20])
		if len(e.srcFilter) > 0 && !e.srcFilter[srcKey] {
			return
		}
		if len(e.dstFilter) > 0 && !e.dstFilter[dstKey] {
			return
		}
		e.rep.IPv4Packets++
	} else {
		if len(l3) < 40 || (l3[0]>>4) != 6 {
			return
		}
		payloadLen := uint32(binary.BigEndian.Uint16(l3[4:6]))
		totLen = 40 + payloadLen
		if totLen > uint32(len(l3)) {
			totLen = uint32(len(l3))
		}
		proto = l3[6]
		if proto == ipProtoUDP && len(l3) >= 48 {
			dport = binary.BigEndian.Uint16(l3[42:44])
		} else if proto == ipProtoTCP && len(l3) >= 60 {
			dport = binary.BigEndian.Uint16(l3[42:44])
			tcpFlags = l3[40+13]
		}
		if !e.opts.IncludeSyn5 && proto == ipProtoUDP && dport == 9998 {
			return
		}
		copy(srcKey[:16], l3[8:24])
		copy(dstKey[:16], l3[24:40])
		if len(e.srcFilter) > 0 && !e.srcFilter[srcKey] {
			return
		}
		if len(e.dstFilter) > 0 && !e.dstFilter[dstKey] {
			return
		}
		e.rep.IPv6Packets++
	}

	// Exact len_feat calculation matching bpf/xdp_v2.c.
	lenFeat := int32(totLen>>3) - 60
	if lenFeat < -120 {
		lenFeat = -120
	} else if lenFeat > 120 {
		lenFeat = 120
	}

	tr, exists := e.flows[srcKey]
	if !exists {
		tr = &liveFlowTracker{
			key:         srcKey,
			isV6:        isV6,
			lastTSNS:    tsNS,
			lastDecayNS: tsNS,
			lastPort:    dport,
			histIdx:     1,
			state: FlowSampleState{
				PktCount:   1,
				ByteCount:  uint64(totLen),
				EwmaLen:    totLen,
				EwmaIATUs:  10000,
				EwmaLogIAT: 13 << 4,
				WindowPkts: 1,
			},
		}
		if totLen <= 80 {
			tr.state.SmallPktCount = 1
		}
		tr.state.RecentLens[0] = int8(lenFeat)
		tr.state.RecentIATs[0] = 0
		switch proto {
		case ipProtoTCP:
			tr.state.TCPCount = 1
			if (tcpFlags & 0x12) == 0x02 {
				tr.state.SynCount = 1
			}
			if (tcpFlags & 0x04) != 0 {
				tr.state.RstCount = 1
			}
			if (tcpFlags & 0x01) != 0 {
				tr.state.FinCount = 1
			}
			if (tcpFlags & 0x08) != 0 {
				tr.state.PshCount = 1
			}
		case ipProtoUDP:
			tr.state.UDPCount = 1
		case ipProtoICMP, ipProtoICMPv6:
			tr.state.ICMPCount = 1
		}
		e.flows[srcKey] = tr
		e.flowOrder = append(e.flowOrder, srcKey)
	} else {
		if tr.lastDecayNS != 0 && tsNS >= tr.lastDecayNS+v2FlowDecayNS {
			tr.state.PortChanges >>= 1
			tr.state.TCPCount >>= 1
			tr.state.UDPCount >>= 1
			tr.state.ICMPCount >>= 1
			tr.state.SynCount >>= 1
			tr.state.RstCount >>= 1
			tr.state.FinCount >>= 1
			tr.state.PshCount >>= 1
			tr.state.SmallPktCount >>= 1
			tr.state.WindowPkts >>= 1
			tr.lastDecayNS = tsNS
		}

		var deltaUsRaw uint64
		if tsNS > tr.lastTSNS {
			deltaUsRaw = (tsNS - tr.lastTSNS) / 1000
		}
		deltaUs := deltaUsRaw
		if deltaUs > 1_000_000 {
			deltaUs = 1_000_000
		}
		deltaUsLog := deltaUsRaw
		if deltaUsLog > 32_000_000 {
			deltaUsLog = 32_000_000
		}
		tr.state.PktCount++
		tr.state.WindowPkts++
		tr.state.ByteCount += uint64(totLen)
		if totLen <= 80 {
			tr.state.SmallPktCount++
		}
		tr.lastTSNS = tsNS
		tr.state.EwmaLen = (tr.state.EwmaLen*7 + totLen) >> 3
		tr.state.EwmaIATUs = (tr.state.EwmaIATUs*7 + uint32(deltaUs)) >> 3

		logQ4 := v2Ilog2U32(uint32(deltaUsLog)) << 4
		var devQ4 uint32
		if logQ4 > tr.state.EwmaLogIAT {
			devQ4 = logQ4 - tr.state.EwmaLogIAT
		} else {
			devQ4 = tr.state.EwmaLogIAT - logQ4
		}
		tr.state.EwmaLogIAT = (tr.state.EwmaLogIAT*7 + logQ4) >> 3
		tr.state.EwmaIATDev = (tr.state.EwmaIATDev*7 + devQ4) >> 3

		switch proto {
		case ipProtoTCP:
			tr.state.TCPCount++
			if (tcpFlags & 0x12) == 0x02 {
				tr.state.SynCount++
			}
			if (tcpFlags & 0x04) != 0 {
				tr.state.RstCount++
			}
			if (tcpFlags & 0x01) != 0 {
				tr.state.FinCount++
			}
			if (tcpFlags & 0x08) != 0 {
				tr.state.PshCount++
			}
		case ipProtoUDP:
			tr.state.UDPCount++
		case ipProtoICMP, ipProtoICMPv6:
			tr.state.ICMPCount++
		}
		if dport != 0 && dport != tr.lastPort {
			if tr.state.PortChanges < 0xFFFF {
				tr.state.PortChanges++
			}
			tr.state.UniquePortXor ^= uint32(dport)
			tr.lastPort = dport
		}
		iatFeat := int32(100) - int32(deltaUs>>6)
		if iatFeat < -120 {
			iatFeat = -120
		} else if iatFeat > 120 {
			iatFeat = 120
		}
		idx := tr.histIdx & 15
		tr.state.RecentLens[idx] = int8(lenFeat)
		tr.state.RecentIATs[idx] = int8(iatFeat)
		tr.histIdx = (idx + 1) & 15
	}

	if e.opts.EvalStride > 0 && tr.state.PktCount >= e.minPkts && (tr.state.PktCount%e.opts.EvalStride) == 0 {
		if e.opts.MaxSamples > 0 && len(e.rep.Samples) >= e.opts.MaxSamples {
			return
		}
		e.rep.Samples = append(e.rep.Samples, V2Sample{
			Features: FlowStateToFeatures(tr.state),
			Label:    e.labelFor(tr),
		})
	}
}

func (e *pcapFlowExtractor) finish() PcapExtractReport {
	if e.opts.EvalStride == 0 {
		sort.Slice(e.flowOrder, func(i, j int) bool {
			return bytes.Compare(e.flowOrder[i][:], e.flowOrder[j][:]) < 0
		})
		for _, k := range e.flowOrder {
			tr := e.flows[k]
			if tr.state.PktCount < e.minPkts {
				continue
			}
			if e.opts.MaxSamples > 0 && len(e.rep.Samples) >= e.opts.MaxSamples {
				break
			}
			e.rep.Samples = append(e.rep.Samples, V2Sample{
				Features: FlowStateToFeatures(tr.state),
				Label:    e.labelFor(tr),
			})
		}
	}
	e.rep.FlowsTracked = len(e.flows)
	e.rep.SamplesEmitted = len(e.rep.Samples)
	return e.rep
}

// ExtractPcapFile reads a classic libpcap (.pcap) or PCAPNG (.pcapng) file and extracts
// 64-D v2 flow samples bit-exact to bpf/xdp_v2.c v2_track_live_flow() + v2_flow_to_features().
func ExtractPcapFile(path string, opts PcapExtractOptions) (PcapExtractReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return PcapExtractReport{}, fmt.Errorf("open pcap %q: %w", path, err)
	}
	defer f.Close()

	maxBytes := opts.MaxBytes
	if maxBytes == 0 {
		maxBytes = MaxPcapBytes
	}
	var r io.Reader = f
	if maxBytes > 0 {
		if fi, statErr := f.Stat(); statErr == nil && fi.Mode().IsRegular() && fi.Size() > maxBytes {
			return PcapExtractReport{}, fmt.Errorf("read pcap %s: file %s exceeds max allowed size %d bytes", path, path, maxBytes)
		}
		r = &boundedDatasetReader{r: f, path: path, maxBytes: maxBytes}
	}
	return ExtractPcap(bufio.NewReaderSize(r, 64*1024), opts)
}

// ExtractPcap parses a classic libpcap (.pcap) or PCAPNG (.pcapng) stream and extracts
// labeled 64-D v2 flow samples.
func ExtractPcap(r io.Reader, opts PcapExtractOptions) (PcapExtractReport, error) {
	if opts.Label < 0 || opts.Label >= V2OutDim {
		return PcapExtractReport{}, fmt.Errorf("default label %d out of range [0..%d]", opts.Label, V2OutDim-1)
	}
	for ipStr, lbl := range opts.LabelBySrcIP {
		if lbl < 0 || lbl >= V2OutDim {
			return PcapExtractReport{}, fmt.Errorf("ip label %q=%d out of range [0..%d]", ipStr, lbl, V2OutDim-1)
		}
	}
	if _, err := ipSliceToFilterSet(opts.IncludeSrcIPs); err != nil {
		return PcapExtractReport{}, fmt.Errorf("include_src_ips: %w", err)
	}
	if _, err := ipSliceToFilterSet(opts.IncludeDstIPs); err != nil {
		return PcapExtractReport{}, fmt.Errorf("include_dst_ips: %w", err)
	}

	var first4 [4]byte
	if _, err := io.ReadFull(r, first4[:]); err != nil {
		return PcapExtractReport{}, fmt.Errorf("read pcap magic: %w", err)
	}

	magicLE := binary.LittleEndian.Uint32(first4[:])
	if magicLE == pcapngBlockSHB {
		return extractPcapNG(first4, r, opts)
	}
	return extractClassicPcap(first4, r, opts)
}

func extractClassicPcap(first4 [4]byte, r io.Reader, opts PcapExtractOptions) (PcapExtractReport, error) {
	var rest [20]byte
	if _, err := io.ReadFull(r, rest[:]); err != nil {
		return PcapExtractReport{}, fmt.Errorf("read pcap global header: %w", err)
	}

	var order binary.ByteOrder
	var nano bool
	switch binary.LittleEndian.Uint32(first4[:]) {
	case 0xa1b2c3d4:
		order = binary.LittleEndian
	case 0xd4c3b2a1:
		order = binary.BigEndian
	case 0xa1b23c4d:
		order = binary.LittleEndian
		nano = true
	case 0x4d3cb2a1:
		order = binary.BigEndian
		nano = true
	default:
		return PcapExtractReport{}, fmt.Errorf("unsupported pcap magic 0x%08x (expected classic .pcap or .pcapng)", binary.LittleEndian.Uint32(first4[:]))
	}
	linkType := order.Uint32(rest[16:20])
	switch linkType {
	case dltEthernet, dltRaw, dltLinuxSLL, dltLinuxSLL2:
	default:
		return PcapExtractReport{}, fmt.Errorf("unsupported pcap link type %d (supported: Ethernet=1, Raw=101, SLL=113, SLL2=276)", linkType)
	}

	ext := newPcapFlowExtractor(opts)
	var recHdr [16]byte
	var pktBuf []byte
	for {
		_, err := io.ReadFull(r, recHdr[:])
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return PcapExtractReport{}, fmt.Errorf("read pcap record header: %w", err)
		}
		tsSec := uint64(order.Uint32(recHdr[0:4]))
		tsSub := uint64(order.Uint32(recHdr[4:8]))
		inclLen := order.Uint32(recHdr[8:12])
		if inclLen > maxPcapRec {
			return PcapExtractReport{}, fmt.Errorf("corrupt pcap record length %d", inclLen)
		}
		if uint32(cap(pktBuf)) < inclLen {
			pktBuf = make([]byte, inclLen)
		}
		pkt := pktBuf[:inclLen]
		if _, err := io.ReadFull(r, pkt); err != nil {
			return PcapExtractReport{}, fmt.Errorf("read pcap packet payload: %w", err)
		}
		var tsNS uint64
		if nano {
			tsNS = tsSec*1_000_000_000 + tsSub
		} else {
			tsNS = tsSec*1_000_000_000 + tsSub*1_000
		}
		ext.ingestPacket(linkType, tsNS, pkt)
	}
	return ext.finish(), nil
}

type pcapngIface struct {
	linkType uint32
	tsResol  uint8 // default 6 (10^-6 s = microseconds)
}

func (iface pcapngIface) toNanoseconds(raw uint64) uint64 {
	if (iface.tsResol & 0x80) != 0 {
		exp := iface.tsResol & 0x7f
		if exp == 0 {
			return raw * 1_000_000_000
		}
		if exp >= 63 {
			return 0
		}
		// raw * 1e9 / 2^exp using float64 safely for typical capture durations
		return uint64(float64(raw) * (1e9 / math.Exp2(float64(exp))))
	}
	exp := iface.tsResol
	switch {
	case exp == 9:
		return raw
	case exp == 6:
		return raw * 1_000
	case exp < 9:
		mul := uint64(1)
		for i := exp; i < 9; i++ {
			mul *= 10
		}
		return raw * mul
	default:
		div := uint64(1)
		for i := uint8(9); i < exp && i < 19; i++ {
			div *= 10
		}
		return raw / div
	}
}

func extractPcapNG(first4 [4]byte, r io.Reader, opts PcapExtractOptions) (PcapExtractReport, error) {
	ext := newPcapFlowExtractor(opts)
	var order binary.ByteOrder = binary.LittleEndian
	var ifaces []pcapngIface
	var bodyBuf []byte

	readBlock := func(haveType bool, blockTypeBytes [4]byte) (uint32, []byte, bool, error) {
		var hdr [8]byte
		if haveType {
			copy(hdr[0:4], blockTypeBytes[:])
			if _, err := io.ReadFull(r, hdr[4:8]); err != nil {
				return 0, nil, false, err
			}
		} else {
			_, err := io.ReadFull(r, hdr[:])
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, nil, true, nil
			}
			if err != nil {
				return 0, nil, false, err
			}
		}

		// SHB block type is palindromic (0x0a0d0d0a) and determines endianness from body[0:4].
		if binary.LittleEndian.Uint32(hdr[0:4]) == pcapngBlockSHB {
			var bom [4]byte
			if _, err := io.ReadFull(r, bom[:]); err != nil {
				return 0, nil, false, fmt.Errorf("read pcapng SHB byte-order magic: %w", err)
			}
			switch binary.LittleEndian.Uint32(bom[:]) {
			case 0x1a2b3c4d:
				order = binary.LittleEndian
			case 0x4d3c2b1a:
				order = binary.BigEndian
			default:
				return 0, nil, false, fmt.Errorf("invalid pcapng byte-order magic 0x%08x", binary.LittleEndian.Uint32(bom[:]))
			}
			totalLen := order.Uint32(hdr[4:8])
			if totalLen < 28 || totalLen > maxPcapRec || (totalLen&3) != 0 {
				return 0, nil, false, fmt.Errorf("invalid pcapng SHB length %d", totalLen)
			}
			remLen := totalLen - 12 // already read 8B header + 4B bom; trailer is 4B
			if uint32(cap(bodyBuf)) < remLen {
				bodyBuf = make([]byte, remLen)
			}
			if _, err := io.ReadFull(r, bodyBuf[:remLen]); err != nil {
				return 0, nil, false, fmt.Errorf("read pcapng SHB body: %w", err)
			}
			return pcapngBlockSHB, bodyBuf[:remLen-4], false, nil
		}

		bType := order.Uint32(hdr[0:4])
		totalLen := order.Uint32(hdr[4:8])
		if totalLen < 12 || totalLen > maxPcapRec || (totalLen&3) != 0 {
			return 0, nil, false, fmt.Errorf("invalid pcapng block length %d for type 0x%08x", totalLen, bType)
		}
		remLen := totalLen - 8
		if uint32(cap(bodyBuf)) < remLen {
			bodyBuf = make([]byte, remLen)
		}
		if _, err := io.ReadFull(r, bodyBuf[:remLen]); err != nil {
			return 0, nil, false, fmt.Errorf("read pcapng block 0x%08x body: %w", bType, err)
		}
		return bType, bodyBuf[:remLen-4], false, nil
	}

	first := true
	for {
		bType, body, eof, err := readBlock(first, first4)
		first = false
		if err != nil {
			return PcapExtractReport{}, err
		}
		if eof {
			break
		}

		switch bType {
		case pcapngBlockSHB:
			ifaces = ifaces[:0]

		case pcapngBlockIDB:
			if len(body) < 8 {
				continue
			}
			iface := pcapngIface{
				linkType: uint32(order.Uint16(body[0:2])),
				tsResol:  6, // PCAPNG default: 10^-6 s (microseconds)
			}
			// Parse IDB options starting at offset 8 for option 9 (if_tsresol).
			for off := 8; off+4 <= len(body); {
				optCode := order.Uint16(body[off : off+2])
				optLen := int(order.Uint16(body[off+2 : off+4]))
				off += 4
				if optCode == 0 { // opt_endofopt
					break
				}
				if off+optLen > len(body) {
					break
				}
				if optCode == 9 && optLen >= 1 {
					iface.tsResol = body[off]
				}
				padded := (optLen + 3) &^ 3
				off += padded
			}
			ifaces = append(ifaces, iface)

		case pcapngBlockEPB:
			if len(body) < 20 {
				continue
			}
			ifaceID := order.Uint32(body[0:4])
			if int(ifaceID) >= len(ifaces) {
				continue
			}
			iface := ifaces[ifaceID]
			tsHigh := uint64(order.Uint32(body[4:8]))
			tsLow := uint64(order.Uint32(body[8:12]))
			capLen := order.Uint32(body[12:16])
			if uint32(len(body)-20) < capLen {
				continue
			}
			tsNS := iface.toNanoseconds((tsHigh << 32) | tsLow)
			ext.ingestPacket(iface.linkType, tsNS, body[20:20+capLen])

		case pcapngBlockSPB:
			if len(body) < 4 || len(ifaces) == 0 {
				continue
			}
			ext.ingestPacket(ifaces[0].linkType, 0, body[4:])
		}
	}

	return ext.finish(), nil
}

func stripLinkLayerIP(linkType uint32, pkt []byte) ([]byte, bool, bool) {
	switch linkType {
	case dltRaw:
		if len(pkt) < 20 {
			return nil, false, false
		}
		ver := pkt[0] >> 4
		if ver == 4 {
			return pkt, false, true
		}
		if ver == 6 && len(pkt) >= 40 {
			return pkt, true, true
		}
		return nil, false, false

	case dltEthernet:
		if len(pkt) < 14 {
			return nil, false, false
		}
		ethType := binary.BigEndian.Uint16(pkt[12:14])
		off := 14
		for i := 0; i < 2 && (ethType == 0x8100 || ethType == 0x88A8); i++ {
			if len(pkt) < off+4 {
				return nil, false, false
			}
			ethType = binary.BigEndian.Uint16(pkt[off+2 : off+4])
			off += 4
		}
		if ethType == 0x0800 && len(pkt) > off {
			return pkt[off:], false, true
		}
		if ethType == 0x86DD && len(pkt) > off {
			return pkt[off:], true, true
		}
		return nil, false, false

	case dltLinuxSLL:
		if len(pkt) < 16 {
			return nil, false, false
		}
		et := binary.BigEndian.Uint16(pkt[14:16])
		if et == 0x0800 {
			return pkt[16:], false, true
		}
		if et == 0x86DD {
			return pkt[16:], true, true
		}
		return nil, false, false

	case dltLinuxSLL2:
		if len(pkt) < 20 {
			return nil, false, false
		}
		et := binary.BigEndian.Uint16(pkt[0:2])
		if et == 0x0800 {
			return pkt[20:], false, true
		}
		if et == 0x86DD {
			return pkt[20:], true, true
		}
		return nil, false, false

	default:
		return nil, false, false
	}
}

// WriteV2SamplesFormatted writes extracted v2 samples as "json", "jsonl", or "csv".
// When appendMode is true (supported for "csv" and "jsonl"), new rows are appended to path.
func WriteV2SamplesFormatted(path, format string, samples []V2Sample, appendMode bool) error {
	if format == "" || format == DatasetFormatAuto {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".csv":
			format = DatasetFormatCSV
		case ".jsonl", ".ndjson":
			format = DatasetFormatJSONL
		default:
			format = DatasetFormatJSON
		}
	}
	switch format {
	case DatasetFormatJSON:
		if appendMode {
			return fmt.Errorf("--append is only supported for csv and jsonl formats")
		}
		return SaveV2SamplesJSON(path, samples)

	case DatasetFormatJSONL:
		var buf bytes.Buffer
		for _, s := range samples {
			b, err := json.Marshal(s)
			if err != nil {
				return err
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
		return writeOrAppendFile(path, buf.Bytes(), appendMode)

	case DatasetFormatCSV:
		var buf bytes.Buffer
		needHeader := true
		if appendMode {
			if info, err := os.Stat(path); err == nil && info.Size() > 0 {
				needHeader = false
			}
		}
		if needHeader {
			for i := 0; i < V2InDim; i++ {
				fmt.Fprintf(&buf, "f%d,", i)
			}
			buf.WriteString("label\n")
		}
		for _, s := range samples {
			for i := 0; i < V2InDim; i++ {
				buf.WriteString(strconv.Itoa(int(s.Features[i])))
				buf.WriteByte(',')
			}
			buf.WriteString(strconv.Itoa(s.Label))
			buf.WriteByte('\n')
		}
		return writeOrAppendFile(path, buf.Bytes(), appendMode)

	default:
		return fmt.Errorf("unsupported output format %q (expected json, jsonl, or csv)", format)
	}
}

func writeOrAppendFile(path string, data []byte, appendMode bool) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if !appendMode {
		return writeFileAtomic(path, data, 0o644)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}
