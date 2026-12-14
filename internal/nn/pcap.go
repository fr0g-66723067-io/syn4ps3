package nn

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxPcapBytes caps single PCAP file reads to prevent OOM DoS (256 MiB).
	MaxPcapBytes int64  = 256 * 1024 * 1024
	maxPcapRec   uint32 = 16 * 1024 * 1024

	dltEthernet  uint32 = 1
	dltRaw       uint32 = 101
	dltLinuxSLL  uint32 = 113
	dltLinuxSLL2 uint32 = 276

	ipProtoICMP = 1
	ipProtoTCP  = 6
	ipProtoUDP  = 17
)

// PcapExtractOptions configures offline extraction of 64-D v2 flow features from classic
// libpcap (.pcap) captures using the exact EWMA and rolling-window math of bpf/xdp_v2.c.
type PcapExtractOptions struct {
	// Label assigns the default class index (0..7) for extracted samples.
	Label int
	// LabelBySrcIP optionally overrides the class index for specific IPv4 source addresses.
	LabelBySrcIP map[string]int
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
}

// PcapExtractReport summarizes an offline PCAP feature-extraction pass.
type PcapExtractReport struct {
	PacketsRead    uint64     `json:"packets_read"`
	IPv4Packets    uint64     `json:"ipv4_packets"`
	FlowsTracked   int        `json:"flows_tracked"`
	SamplesEmitted int        `json:"samples_emitted"`
	Samples        []V2Sample `json:"-"`
}

type liveFlowTracker struct {
	srcIP    [4]byte
	lastTSNS uint64
	lastPort uint16
	histIdx  uint8
	state    FlowSampleState
}

// ExtractPcapFile reads a classic libpcap (.pcap) file and extracts 64-D v2 flow samples
// bit-exact to bpf/xdp_v2.c v2_track_live_flow() + v2_flow_to_features().
func ExtractPcapFile(path string, opts PcapExtractOptions) (PcapExtractReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return PcapExtractReport{}, fmt.Errorf("open pcap %q: %w", path, err)
	}
	defer f.Close()
	return ExtractPcap(io.LimitReader(f, MaxPcapBytes+1), opts)
}

// ExtractPcap parses a classic libpcap stream and extracts labeled 64-D v2 flow samples.
func ExtractPcap(r io.Reader, opts PcapExtractOptions) (PcapExtractReport, error) {
	if opts.Label < 0 || opts.Label >= V2OutDim {
		return PcapExtractReport{}, fmt.Errorf("default label %d out of range [0..%d]", opts.Label, V2OutDim-1)
	}
	for ipStr, lbl := range opts.LabelBySrcIP {
		if lbl < 0 || lbl >= V2OutDim {
			return PcapExtractReport{}, fmt.Errorf("ip label %q=%d out of range [0..%d]", ipStr, lbl, V2OutDim-1)
		}
	}
	minPkts := opts.MinPackets
	if minPkts == 0 {
		minPkts = 1
	}

	var ghdr [24]byte
	if _, err := io.ReadFull(r, ghdr[:]); err != nil {
		return PcapExtractReport{}, fmt.Errorf("read pcap global header: %w", err)
	}

	var order binary.ByteOrder
	var nano bool
	switch binary.LittleEndian.Uint32(ghdr[0:4]) {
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
		return PcapExtractReport{}, fmt.Errorf("unsupported pcap magic 0x%08x (expected classic libpcap .pcap)", binary.LittleEndian.Uint32(ghdr[0:4]))
	}
	linkType := order.Uint32(ghdr[20:24])
	switch linkType {
	case dltEthernet, dltRaw, dltLinuxSLL, dltLinuxSLL2:
	default:
		return PcapExtractReport{}, fmt.Errorf("unsupported pcap link type %d (supported: Ethernet=1, Raw=101, SLL=113, SLL2=276)", linkType)
	}

	var rep PcapExtractReport
	flows := make(map[[4]byte]*liveFlowTracker)
	var flowOrder [][4]byte

	labelFor := func(src [4]byte) int {
		if len(opts.LabelBySrcIP) > 0 {
			if lbl, ok := opts.LabelBySrcIP[net.IP(src[:]).String()]; ok {
				return lbl
			}
		}
		return opts.Label
	}

	var recHdr [16]byte
	var pktBuf []byte
	for {
		_, err := io.ReadFull(r, recHdr[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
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
		rep.PacketsRead++

		var tsNS uint64
		if nano {
			tsNS = tsSec*1_000_000_000 + tsSub
		} else {
			tsNS = tsSec*1_000_000_000 + tsSub*1_000
		}

		ipBytes, ok := stripLinkLayerIPv4(linkType, pkt)
		if !ok || len(ipBytes) < 20 {
			continue
		}
		if (ipBytes[0] >> 4) != 4 {
			continue
		}
		ihl := int(ipBytes[0]&0x0F) * 4
		if ihl < 20 || ihl > len(ipBytes) {
			continue
		}
		totLen := uint32(binary.BigEndian.Uint16(ipBytes[2:4]))
		if totLen > uint32(len(ipBytes)) {
			totLen = uint32(len(ipBytes))
		}
		proto := ipBytes[9]
		fragOff := binary.BigEndian.Uint16(ipBytes[6:8]) & 0x1FFF

		var dport uint16
		if fragOff == 0 && len(ipBytes) >= ihl+4 {
			if proto == ipProtoUDP || proto == ipProtoTCP {
				dport = binary.BigEndian.Uint16(ipBytes[ihl+2 : ihl+4])
			}
		}
		if !opts.IncludeSyn5 && proto == ipProtoUDP && dport == 9998 {
			continue
		}
		rep.IPv4Packets++

		var src [4]byte
		copy(src[:], ipBytes[12:16])

		// Exact len_feat calculation matching bpf/xdp_v2.c:632-636.
		lenFeat := int32(totLen>>3) - 60
		if lenFeat < -120 {
			lenFeat = -120
		} else if lenFeat > 120 {
			lenFeat = 120
		}

		tr, exists := flows[src]
		if !exists {
			tr = &liveFlowTracker{
				srcIP:    src,
				lastTSNS: tsNS,
				lastPort: dport,
				histIdx:  1,
				state: FlowSampleState{
					PktCount:  1,
					ByteCount: uint64(totLen),
					EwmaLen:   totLen,
					EwmaIATUs: 10000,
				},
			}
			tr.state.RecentLens[0] = int8(lenFeat)
			tr.state.RecentIATs[0] = 0
			switch proto {
			case ipProtoTCP:
				tr.state.TCPCount = 1
			case ipProtoUDP:
				tr.state.UDPCount = 1
			case ipProtoICMP:
				tr.state.ICMPCount = 1
			}
			flows[src] = tr
			flowOrder = append(flowOrder, src)
		} else {
			var deltaUs uint64
			if tsNS > tr.lastTSNS {
				deltaUs = (tsNS - tr.lastTSNS) / 1000
			}
			if deltaUs > 1_000_000 {
				deltaUs = 1_000_000
			}
			tr.state.PktCount++
			tr.state.ByteCount += uint64(totLen)
			tr.lastTSNS = tsNS
			tr.state.EwmaLen = (tr.state.EwmaLen*7 + totLen) >> 3
			tr.state.EwmaIATUs = (tr.state.EwmaIATUs*7 + uint32(deltaUs)) >> 3

			switch proto {
			case ipProtoTCP:
				tr.state.TCPCount++
			case ipProtoUDP:
				tr.state.UDPCount++
			case ipProtoICMP:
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

		if opts.EvalStride > 0 && tr.state.PktCount >= minPkts && (tr.state.PktCount%opts.EvalStride) == 0 {
			if opts.MaxSamples > 0 && len(rep.Samples) >= opts.MaxSamples {
				continue
			}
			rep.Samples = append(rep.Samples, V2Sample{
				Features: FlowStateToFeatures(tr.state),
				Label:    labelFor(src),
			})
		}
	}

	if opts.EvalStride == 0 {
		// Deterministic IP order for final per-flow snapshots.
		sort.Slice(flowOrder, func(i, j int) bool {
			return bytes.Compare(flowOrder[i][:], flowOrder[j][:]) < 0
		})
		for _, src := range flowOrder {
			tr := flows[src]
			if tr.state.PktCount < minPkts {
				continue
			}
			if opts.MaxSamples > 0 && len(rep.Samples) >= opts.MaxSamples {
				break
			}
			rep.Samples = append(rep.Samples, V2Sample{
				Features: FlowStateToFeatures(tr.state),
				Label:    labelFor(src),
			})
		}
	}

	rep.FlowsTracked = len(flows)
	rep.SamplesEmitted = len(rep.Samples)
	return rep, nil
}

func stripLinkLayerIPv4(linkType uint32, pkt []byte) ([]byte, bool) {
	switch linkType {
	case dltRaw:
		return pkt, len(pkt) >= 20
	case dltEthernet:
		if len(pkt) < 14 {
			return nil, false
		}
		ethType := binary.BigEndian.Uint16(pkt[12:14])
		off := 14
		for i := 0; i < 2 && (ethType == 0x8100 || ethType == 0x88A8); i++ {
			if len(pkt) < off+4 {
				return nil, false
			}
			ethType = binary.BigEndian.Uint16(pkt[off+2 : off+4])
			off += 4
		}
		if ethType != 0x0800 {
			return nil, false
		}
		return pkt[off:], len(pkt) > off
	case dltLinuxSLL:
		if len(pkt) < 16 {
			return nil, false
		}
		if binary.BigEndian.Uint16(pkt[14:16]) != 0x0800 {
			return nil, false
		}
		return pkt[16:], len(pkt) > 16
	case dltLinuxSLL2:
		if len(pkt) < 20 {
			return nil, false
		}
		if binary.BigEndian.Uint16(pkt[0:2]) != 0x0800 {
			return nil, false
		}
		return pkt[20:], len(pkt) > 20
	default:
		return nil, false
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
