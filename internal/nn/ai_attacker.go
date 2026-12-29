package nn

import (
	"fmt"
	"math"
	"math/rand"
	"net"
	"strconv"
	"strings"
)

const (
	// DatasetTypeNetwork selects the default 8-class v2 network telemetry taxonomy (V2ClassNames).
	DatasetTypeNetwork = "network"
	// DatasetTypeAIAttacker selects the 8-class defensive AI-attacker PCAP/flow taxonomy (AIAttackerClassNames).
	DatasetTypeAIAttacker = "ai_attacker"

	AIAttackerClassBenign      = 0
	AIAttackerClassAttacker    = 1
	AIAttackerClassPortScan    = 2
	AIAttackerClassExfilTunnel = 3
	AIAttackerClassDNSAmp      = 4
	AIAttackerClassC2Beacon    = 5
	AIAttackerClassLateralSMB  = 6
	AIAttackerClassBurstDDoS   = 7

	// AIAttackerPolicyMask blocks class 1 (ai_attacker) only (0x02).
	// Note that v2-serve's default --policy-mask 0x06 (0x02|0x04) already blocks class 1.
	AIAttackerPolicyMask uint32 = 1 << AIAttackerClassAttacker
	// AIAttackerFullPolicyMask blocks all non-benign classes 1..7 (0xFE).
	AIAttackerFullPolicyMask uint32 = 0xFE

	defaultAIAttackerEvalStride        uint64 = 4
	defaultAIAttackerMinPackets        uint64 = 4
	defaultAIAttackerMaxSamplesPerSide int    = 2000
	defaultAIAttackerSyntheticCount    int    = 400
)

// AIAttackerClassNames maps v2 output classes 0..7 for defensive blocking of autonomous
// AI-attacker network flows extracted from PCAP/PCAPNG captures or live XDP v2_flow_map.
// Class 0 is always allowed (benign_web) and class 1 is ai_attacker (bit 1 = 0x02).
var AIAttackerClassNames = [V2OutDim]string{
	"benign_web",
	"ai_attacker",
	"port_scan",
	"exfil_tunnel",
	"dns_amp",
	"c2_beacon",
	"lateral_smb",
	"burst_ddos",
}

// NormalizeDatasetType validates and canonicalizes a v2 training/display data type.
func NormalizeDatasetType(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", DatasetTypeNetwork, "default", "v2":
		return DatasetTypeNetwork, nil
	case DatasetTypeAIAttacker, "ai-attacker", "aiattacker":
		return DatasetTypeAIAttacker, nil
	default:
		return "", fmt.Errorf("unsupported data type %q (want %q or %q)", raw, DatasetTypeNetwork, DatasetTypeAIAttacker)
	}
}

// V2ClassNamesForType returns the 8-class label table for the given v2 data type.
func V2ClassNamesForType(dataType string) ([V2OutDim]string, error) {
	norm, err := NormalizeDatasetType(dataType)
	if err != nil {
		return [V2OutDim]string{}, err
	}
	if norm == DatasetTypeAIAttacker {
		return AIAttackerClassNames, nil
	}
	return V2ClassNames, nil
}

// V2ClassNameForType resolves a predicted v2 class index (0..7) to its display name
// for the given data type ("network" or "ai_attacker").
func V2ClassNameForType(dataType string, cls uint8) string {
	names, err := V2ClassNamesForType(dataType)
	if err != nil {
		names = V2ClassNames
	}
	if int(cls) < len(names) {
		return names[cls]
	}
	return fmt.Sprintf("class_%d", cls)
}

// ParseAIAttackerLabel parses a numeric label (0..7) or class name from AIAttackerClassNames.
func ParseAIAttackerLabel(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if idx, err := strconv.Atoi(s); err == nil {
		if idx < 0 || idx >= V2OutDim {
			return 0, fmt.Errorf("label %d out of range [0..%d]", idx, V2OutDim-1)
		}
		return idx, nil
	}
	lower := strings.ToLower(s)
	switch lower {
	case "benign":
		return AIAttackerClassBenign, nil
	case "ai-attacker", "aiattacker":
		return AIAttackerClassAttacker, nil
	}
	for i, name := range AIAttackerClassNames {
		if lower == name {
			return i, nil
		}
	}
	return 0, fmt.Errorf("unknown ai_attacker label %q (want 0..7 or one of %s)", raw, strings.Join(AIAttackerClassNames[:], ", "))
}

// AIAttackerTrainOptions configures building and training a defensive v2 XDP model
// for blocking AI-attacker flows captured in PCAP/PCAPNG files or pre-extracted datasets.
type AIAttackerTrainOptions struct {
	Seed       int64
	Epochs     int
	SplitRatio float64

	// AttackPcapPaths lists one or more .pcap/.pcapng files containing AI attacker traffic.
	// When AttackSrcIPs is empty, every extracted flow is labeled ai_attacker (1).
	// When AttackSrcIPs is non-empty, only listed source IPs are labeled ai_attacker (1)
	// and all other source IPs in the PCAP are labeled benign_web (0).
	AttackPcapPaths []string
	// BenignPcapPaths lists optional .pcap/.pcapng files containing benign baseline traffic
	// (labeled benign_web = 0).
	BenignPcapPaths []string
	// AttackSrcIPs optionally restricts which source IPs inside AttackPcapPaths are labeled
	// ai_attacker (1); all other flows in AttackPcapPaths are labeled benign_web (0).
	AttackSrcIPs []string
	// OnlySrcIPs optionally drops packets whose source IP is not in this list while reading
	// AttackPcapPaths (use on bidirectional captures so target server replies are excluded).
	OnlySrcIPs []string
	// OnlyDstIPs optionally drops packets whose destination IP is not in this list while
	// reading AttackPcapPaths and BenignPcapPaths (e.g. target ingress IP 10.99.42.20).
	OnlyDstIPs []string

	// DatasetPath optionally loads a pre-extracted CSV/JSON/JSONL dataset using
	// AIAttackerClassNames (can be used alone or alongside PCAP inputs).
	DatasetPath     string
	DatasetFormat   string
	DatasetScale    string
	DatasetMaxBytes int64

	// PCAP extraction settings (matching bpf/xdp_v2.c v2_track_live_flow).
	EvalStride   uint64 // default 4
	MinPackets   uint64 // default 4
	IncludeSyn5  bool
	PcapMaxBytes int64 // 0 = default MaxPcapBytes (1 GiB), <0 = unlimited

	// Sampling & class-balance controls.
	// MaxSamplesPerSide caps extracted attack and benign samples via early-preserving
	// timeline sampling (default 2000; <0 disables capping and keeps every sample).
	MaxSamplesPerSide int
	// SyntheticBenign controls how many synthetic multi-protocol benign flows to add
	// when real benign samples are absent or sparse (0 = auto-balance to attack count;
	// <0 disables synthetic benign augmentation).
	SyntheticBenign int
	// IncludeOtherAttacks adds flow-calibrated background attack classes 2..7
	// (port_scan..burst_ddos) alongside benign_web (0) and ai_attacker (1).
	// Defaults to false so single-purpose ai_attacker defensive models maximize
	// Softmax confidence and quantization margin between benign_web and ai_attacker.
	IncludeOtherAttacks bool
	// SyntheticAttack controls synthetic ai_attacker sample count when neither PCAP
	// nor DatasetPath provides attack samples (default 400).
	SyntheticAttack int
}

// AIAttackerDatasetStats summarizes the composition of a built ai_attacker training dataset.
type AIAttackerDatasetStats struct {
	TotalSamples        int           `json:"total_samples"`
	ClassCounts         [V2OutDim]int `json:"class_counts"`
	AttackPcapExtracted int           `json:"attack_pcap_extracted,omitempty"`
	AttackPcapKept      int           `json:"attack_pcap_kept,omitempty"`
	BenignPcapExtracted int           `json:"benign_pcap_extracted,omitempty"`
	BenignPcapKept      int           `json:"benign_pcap_kept,omitempty"`
	DatasetLoaded       int           `json:"dataset_loaded,omitempty"`
	SyntheticBenign     int           `json:"synthetic_benign,omitempty"`
	SyntheticAttack     int           `json:"synthetic_attack,omitempty"`
	OtherAttackSamples  int           `json:"other_attack_samples,omitempty"`
	Scaler              *Scaler       `json:"-"`
	FullAttackEvalPool  []V2Sample    `json:"-"`
}

// AIAttackerTrainReport extends V2TrainReport with defensive blocking metrics for ai_attacker.
type AIAttackerTrainReport struct {
	V2TrainReport
	DataType              string                 `json:"data_type"`
	ClassNames            [V2OutDim]string       `json:"class_names"`
	RecommendedPolicyMask uint32                 `json:"recommended_policy_mask"`
	FullPolicyMask        uint32                 `json:"full_policy_mask"`
	DatasetStats          AIAttackerDatasetStats `json:"dataset_stats"`
	AttackRecall          float64                `json:"attack_recall"`
	AttackBlockedRate     float64                `json:"attack_blocked_rate"`
	BenignFalsePositive   float64                `json:"benign_false_positive_rate"`
	FullPcapAttackRecall  float64                `json:"full_pcap_attack_recall,omitempty"`
	FullPcapAttackEvalN   int                    `json:"full_pcap_attack_eval_samples,omitempty"`
	TrainingDataset       []V2Sample             `json:"-"`
}

func clampRound(v float64, lo, hi int) int {
	r := int(math.Round(v))
	if r < lo {
		return lo
	}
	if r > hi {
		return hi
	}
	return r
}

func fillFlowHistory(rng *rand.Rand, fs *FlowSampleState, baseLen, lenJitter, baseIAT int, iatJitterFrac float64) {
	for i := 0; i < 16; i++ {
		if uint64(i) < fs.PktCount {
			lf := int32((clampRound(float64(baseLen)+rng.NormFloat64()*float64(lenJitter), 40, 1480))>>3) - 60
			tf := 100 - int32((clampRound(float64(baseIAT)+rng.NormFloat64()*float64(baseIAT)*iatJitterFrac, 5, 200000))>>6)
			fs.RecentLens[i] = v2ClampS8(lf)
			fs.RecentIATs[i] = v2ClampS8(tf)
		}
	}
}

// GenerateBenignFlowDataset produces flow-calibrated benign_web (class 0) samples across
// realistic multi-protocol benign traffic (short & long-lived single-port HTTPS/HTTP TCP,
// interactive SSH/API TCP, UDP DNS/NTP, and ICMP healthchecks) so defensive AI-attacker
// models do not false-positive on normal TCP or high-volume single-port traffic.
func GenerateBenignFlowDataset(seed int64, count int) []V2Sample {
	if count <= 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(seed))
	samples := make([]V2Sample, 0, count)

	for n := 0; n < count; n++ {
		var fs FlowSampleState
		var baseLen, lenJitter, baseIAT int
		iatJitter := 0.25

		switch n % 4 {
		case 0:
			// Benign HTTPS/HTTP web session: single destination port (0-1 port changes),
			// medium-to-large payloads, human/page-load IATs.
			pkts := clampRound(6+rng.Float64()*80, 4, 140)
			baseLen = clampRound(520+rng.NormFloat64()*320, 140, 1460)
			lenJitter = 120
			baseIAT = clampRound(18000+rng.NormFloat64()*14000, 3000, 140000)
			fs.PktCount = uint64(pkts)
			fs.ByteCount = uint64(pkts * baseLen)
			fs.EwmaLen = uint32(baseLen)
			fs.EwmaIATUs = uint32(baseIAT)
			fs.TCPCount = uint32(pkts)
			fs.PortChanges = uint16(rng.Intn(2))
			if fs.PortChanges > 0 {
				fs.UniquePortXor = 443 ^ 80
			}
		case 1:
			// Benign long-lived TCP stream / API / download: high packet & byte volume
			// on a single port (0-2 port changes), proving high TCP volume != ai_attacker.
			pkts := clampRound(180+rng.Float64()*1400, 120, 2000)
			baseLen = clampRound(900+rng.NormFloat64()*340, 220, 1480)
			lenJitter = 150
			baseIAT = clampRound(4500+rng.NormFloat64()*3500, 700, 35000)
			fs.PktCount = uint64(pkts)
			fs.ByteCount = uint64(pkts * baseLen)
			fs.EwmaLen = uint32(baseLen)
			fs.EwmaIATUs = uint32(baseIAT)
			fs.TCPCount = uint32(pkts)
			fs.PortChanges = uint16(rng.Intn(3))
			if fs.PortChanges > 0 {
				fs.UniquePortXor = uint32(443 ^ (8080 * int(fs.PortChanges)))
			}
		case 2:
			// Benign interactive SSH / steady small-packet control TCP on 1 port:
			// small packets (52..240B) with slow interactive IAT and 0-1 port changes.
			pkts := clampRound(8+rng.Float64()*240, 4, 400)
			baseLen = clampRound(110+rng.NormFloat64()*45, 52, 240)
			lenJitter = 28
			baseIAT = clampRound(45000+rng.NormFloat64()*30000, 12000, 200000)
			fs.PktCount = uint64(pkts)
			fs.ByteCount = uint64(pkts * baseLen)
			fs.EwmaLen = uint32(baseLen)
			fs.EwmaIATUs = uint32(baseIAT)
			fs.TCPCount = uint32(pkts)
			fs.PortChanges = uint16(rng.Intn(2))
			if fs.PortChanges > 0 {
				fs.UniquePortXor = 22
			}
		default:
			// Benign UDP DNS/NTP or ICMP ping/healthcheck: calm IAT, 0-1 port changes.
			pkts := clampRound(6+rng.Float64()*40, 4, 80)
			baseLen = clampRound(92+rng.NormFloat64()*30, 52, 200)
			lenJitter = 20
			baseIAT = clampRound(30000+rng.NormFloat64()*20000, 8000, 160000)
			fs.PktCount = uint64(pkts)
			fs.ByteCount = uint64(pkts * baseLen)
			fs.EwmaLen = uint32(baseLen)
			fs.EwmaIATUs = uint32(baseIAT)
			if rng.Intn(2) == 0 {
				fs.ICMPCount = uint32(pkts)
			} else {
				fs.UDPCount = uint32(pkts)
			}
			fs.PortChanges = uint16(rng.Intn(2))
			if fs.PortChanges > 0 {
				fs.UniquePortXor = 53
			}
		}

		fs.WindowPkts = uint32(fs.PktCount)
		if baseLen <= 80 {
			fs.SmallPktCount = fs.WindowPkts
		} else {
			// Realistic ACK/keepalive small packets in normal HTTP/HTTPS sessions (~15-35%).
			fs.SmallPktCount = uint32(clampRound(float64(fs.WindowPkts)*(0.15+rng.Float64()*0.20), 0, int(fs.WindowPkts)))
		}
		fs.EwmaLogIAT = v2Ilog2U32(fs.EwmaIATUs) << 4
		fs.EwmaIATDev = uint32(clampRound(8+rng.Float64()*20, 0, 40))
		if fs.TCPCount > 0 {
			fs.SynCount = uint32(clampRound(1+rng.Float64()*2, 1, int(fs.TCPCount)))
			fs.FinCount = uint32(clampRound(float64(fs.SynCount), 0, int(fs.TCPCount)))
			fs.PshCount = uint32(clampRound(float64(fs.TCPCount)*(0.35+rng.Float64()*0.35), 1, int(fs.TCPCount)))
		}

		fillFlowHistory(rng, &fs, baseLen, lenJitter, baseIAT, iatJitter)
		samples = append(samples, V2Sample{
			Features: FlowStateToFeatures(fs),
			Label:    AIAttackerClassBenign,
		})
	}
	rng.Shuffle(len(samples), func(i, j int) {
		samples[i], samples[j] = samples[j], samples[i]
	})
	return samples
}

// generateAIAttackerSyntheticSamples synthesizes flow-calibrated ai_attacker (class 1)
// vectors capturing autonomous offensive-agent behavior in FlowStateToFeatures space:
// early multi-port TCP recon ramp-up and sustained bimodal (LLM think-pause + automated
// high-speed tool burst) multi-service probing/exploitation.
func generateAIAttackerSyntheticSamples(seed int64, count int) []V2Sample {
	if count <= 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(seed))
	samples := make([]V2Sample, 0, count)

	for n := 0; n < count; n++ {
		var fs FlowSampleState
		var baseLen, baseIAT int

		if n%3 == 0 {
			// Early-stage ramp-up (first 4..60 packets): rapid TCP port switching
			// with small probe/SYN/HTTP packets while volume is still climbing.
			pkts := clampRound(4+rng.Float64()*56, 4, 64)
			baseLen = clampRound(68+rng.NormFloat64()*22, 48, 180)
			baseIAT = clampRound(2500+rng.NormFloat64()*4000, 80, 25000)
			fs.PktCount = uint64(pkts)
			fs.ByteCount = uint64(pkts * baseLen)
			fs.EwmaLen = uint32(baseLen)
			fs.EwmaIATUs = uint32(baseIAT)
			fs.TCPCount = uint32(pkts)
			minChanges := 3
			if pkts > 8 {
				minChanges = 6
			}
			fs.PortChanges = uint16(clampRound(float64(pkts)*0.75, minChanges, 60))
			fs.UniquePortXor = uint32(rng.Intn(65535))
		} else {
			// Sustained autonomous agent recon/fuzz/exploit loop: high TCP volume,
			// saturated PortChanges across multiple target services, bimodal burst/pause IATs.
			pkts := clampRound(80+rng.Float64()*1800, 60, 2000)
			baseLen = clampRound(84+rng.NormFloat64()*40, 48, 260)
			if rng.Intn(4) == 0 {
				// Think-time pause window between tool calls.
				baseIAT = clampRound(9000+rng.NormFloat64()*6000, 3200, 40000)
			} else {
				// Active automated tool burst window.
				baseIAT = clampRound(700+rng.NormFloat64()*750, 40, 3200)
			}
			fs.PktCount = uint64(pkts)
			fs.ByteCount = uint64(pkts * baseLen)
			fs.EwmaLen = uint32(baseLen)
			fs.EwmaIATUs = uint32(baseIAT)
			fs.TCPCount = uint32(pkts)
			fs.PortChanges = uint16(clampRound(24+rng.Float64()*400, 20, 600))
			fs.UniquePortXor = uint32(rng.Intn(65535))
		}

		fs.WindowPkts = uint32(fs.PktCount)
		fs.SmallPktCount = uint32(clampRound(float64(fs.WindowPkts)*(0.60+rng.Float64()*0.35), 1, int(fs.WindowPkts)))
		fs.EwmaLogIAT = v2Ilog2U32(fs.EwmaIATUs) << 4
		fs.EwmaIATDev = uint32(clampRound(45+rng.Float64()*75, 25, 140))
		if fs.TCPCount > 0 {
			if n%3 == 0 {
				fs.SynCount = uint32(clampRound(float64(fs.TCPCount)*(0.50+rng.Float64()*0.45), 1, int(fs.TCPCount)))
				fs.RstCount = uint32(clampRound(float64(fs.TCPCount)*0.10, 0, int(fs.TCPCount)))
				fs.PshCount = uint32(clampRound(float64(fs.TCPCount)*0.10, 0, int(fs.TCPCount)))
			} else {
				fs.SynCount = uint32(clampRound(float64(fs.TCPCount)*(0.25+rng.Float64()*0.35), 1, int(fs.TCPCount)))
				fs.FinCount = uint32(clampRound(float64(fs.TCPCount)*(0.15+rng.Float64()*0.20), 0, int(fs.TCPCount)))
				fs.RstCount = uint32(clampRound(float64(fs.TCPCount)*(0.05+rng.Float64()*0.15), 0, int(fs.TCPCount)))
				fs.PshCount = uint32(clampRound(float64(fs.TCPCount)*(0.10+rng.Float64()*0.20), 0, int(fs.TCPCount)))
			}
		}

		// Populate bimodal recent history: fast burst packets with occasional LLM pause spikes.
		for i := 0; i < 16; i++ {
			if uint64(i) < fs.PktCount {
				lf := int32((clampRound(float64(baseLen)+rng.NormFloat64()*24, 44, 320))>>3) - 60
				pktIAT := clampRound(float64(baseIAT)+rng.NormFloat64()*float64(baseIAT)*0.35, 20, 120000)
				if rng.Intn(10) == 0 {
					// Periodic reasoning/tool turnaround pause.
					pktIAT = clampRound(20000+rng.Float64()*80000, 12000, 160000)
				}
				tf := 100 - int32(pktIAT>>6)
				fs.RecentLens[i] = v2ClampS8(lf)
				fs.RecentIATs[i] = v2ClampS8(tf)
			}
		}

		samples = append(samples, V2Sample{
			Features: FlowStateToFeatures(fs),
			Label:    AIAttackerClassAttacker,
		})
	}
	return samples
}

// generateAIAttackerBackgroundAttacks synthesizes flow-calibrated samples for classes
// 2..7 in AIAttackerClassNames (port_scan, exfil_tunnel, dns_amp, c2_beacon, lateral_smb, burst_ddos).
func generateAIAttackerBackgroundAttacks(seed int64, perClass int) []V2Sample {
	if perClass <= 0 {
		return nil
	}
	// Reuse the flow-calibrated generator and remap V2ClassNames indices into AIAttackerClassNames:
	//   V2 class 1 (burst_ddos) -> AIAttackerClassBurstDDoS (7)
	//   V2 classes 2..6         -> unchanged (port_scan..lateral_smb)
	//   V2 classes 0, 7         -> omitted (benign_web and ai_attacker have dedicated generators)
	raw := generateFlowCalibratedDataset(seed, perClass)
	out := make([]V2Sample, 0, perClass*6)
	for _, s := range raw {
		switch s.Label {
		case 1:
			s.Label = AIAttackerClassBurstDDoS
			out = append(out, s)
		case 2, 3, 4, 5, 6:
			out = append(out, s)
		}
	}
	return out
}

// GenerateAIAttackerFlowDataset produces a balanced 8-class flow-calibrated dataset
// matching AIAttackerClassNames (class 0 = benign_web, class 1 = ai_attacker, classes 2..7 = other attacks).
func GenerateAIAttackerFlowDataset(seed int64, perClass int) []V2Sample {
	if perClass <= 0 {
		return nil
	}
	benign := GenerateBenignFlowDataset(seed+11, perClass)
	attack := generateAIAttackerSyntheticSamples(seed+29, perClass)
	other := generateAIAttackerBackgroundAttacks(seed+47, perClass)

	samples := make([]V2Sample, 0, len(benign)+len(attack)+len(other))
	samples = append(samples, benign...)
	samples = append(samples, attack...)
	samples = append(samples, other...)

	rng := rand.New(rand.NewSource(seed + 71))
	rng.Shuffle(len(samples), func(i, j int) {
		samples[i], samples[j] = samples[j], samples[i]
	})
	return samples
}

// sampleFlowTimeline deterministically downsamples a chronologically ordered flow-sample
// slice to at most maxSamples while preserving the earliest 25% ramp-up snapshots verbatim
// and evenly striding across the remaining steady-state timeline.
func sampleFlowTimeline(samples []V2Sample, maxSamples int) (kept []V2Sample, remainder []V2Sample) {
	if maxSamples <= 0 || len(samples) <= maxSamples {
		return append([]V2Sample(nil), samples...), nil
	}
	earlyN := maxSamples / 4
	if earlyN < 1 {
		earlyN = 1
	}
	if earlyN > len(samples) {
		earlyN = len(samples)
	}
	kept = make([]V2Sample, 0, maxSamples)
	kept = append(kept, samples[:earlyN]...)

	rest := samples[earlyN:]
	need := maxSamples - len(kept)
	if need <= 0 || len(rest) == 0 {
		return kept, append([]V2Sample(nil), rest...)
	}

	selected := make([]bool, len(rest))
	for i := 0; i < need; i++ {
		idx := (i * len(rest)) / need
		if idx >= len(rest) {
			idx = len(rest) - 1
		}
		if !selected[idx] {
			selected[idx] = true
			kept = append(kept, rest[idx])
		}
	}
	// Retain up to 4096 unsampled timeline rows for independent full-PCAP recall reporting.
	const maxRemainderEval = 4096
	unselectedCount := len(rest) - (len(kept) - earlyN)
	if unselectedCount > 0 {
		step := 1
		if unselectedCount > maxRemainderEval {
			step = unselectedCount / maxRemainderEval
		}
		seen := 0
		for i, s := range rest {
			if selected[i] {
				continue
			}
			if seen%step == 0 && len(remainder) < maxRemainderEval {
				remainder = append(remainder, s)
			}
			seen++
		}
	}
	return kept, remainder
}

// sampleFlowTimelineMulti balances a total sample budget fairly across multiple
// independent capture slices so early ramp-up packets from every file/framework are
// preserved rather than letting the first file consume the entire early quota.
func sampleFlowTimelineMulti(slices [][]V2Sample, maxSamples int) (kept []V2Sample, remainder []V2Sample) {
	nonEmpty := make([][]V2Sample, 0, len(slices))
	total := 0
	for _, s := range slices {
		if len(s) > 0 {
			nonEmpty = append(nonEmpty, s)
			total += len(s)
		}
	}
	if len(nonEmpty) == 0 {
		return nil, nil
	}
	if maxSamples <= 0 || total <= maxSamples {
		kept = make([]V2Sample, 0, total)
		for _, s := range nonEmpty {
			kept = append(kept, s...)
		}
		return kept, nil
	}
	if len(nonEmpty) == 1 {
		return sampleFlowTimeline(nonEmpty[0], maxSamples)
	}

	// Iteratively water-fill quotas across files so small captures keep all rows and
	// large captures share the remaining budget evenly.
	quotas := make([]int, len(nonEmpty))
	done := make([]bool, len(nonEmpty))
	remainingBudget := maxSamples
	active := len(nonEmpty)
	for remainingBudget > 0 && active > 0 {
		share := remainingBudget / active
		if share == 0 {
			share = 1
		}
		progressed := false
		for i, s := range nonEmpty {
			if done[i] || remainingBudget <= 0 {
				continue
			}
			avail := len(s) - quotas[i]
			grant := share
			if grant > avail {
				grant = avail
			}
			if grant > remainingBudget {
				grant = remainingBudget
			}
			quotas[i] += grant
			remainingBudget -= grant
			if grant > 0 {
				progressed = true
			}
			if quotas[i] >= len(s) {
				done[i] = true
				active--
			}
		}
		if !progressed {
			break
		}
	}

	const maxRemainderEval = 4096
	perFileRemCap := maxRemainderEval / len(nonEmpty)
	if perFileRemCap < 1 {
		perFileRemCap = 1
	}
	kept = make([]V2Sample, 0, maxSamples)
	for i, s := range nonEmpty {
		if quotas[i] <= 0 {
			continue
		}
		k, r := sampleFlowTimeline(s, quotas[i])
		kept = append(kept, k...)
		if len(r) > perFileRemCap {
			step := len(r) / perFileRemCap
			if step < 1 {
				step = 1
			}
			for j := 0; j < len(r) && len(remainder) < maxRemainderEval; j += step {
				remainder = append(remainder, r[j])
			}
		} else if len(r) > 0 && len(remainder) < maxRemainderEval {
			room := maxRemainderEval - len(remainder)
			if len(r) > room {
				r = r[:room]
			}
			remainder = append(remainder, r...)
		}
	}
	return kept, remainder
}

// BuildAIAttackerDataset builds a balanced, flow-calibrated v2 dataset for defensive
// ai_attacker blocking from PCAP/PCAPNG captures, pre-extracted datasets, and/or synthetic flows.
func BuildAIAttackerDataset(opts AIAttackerTrainOptions) ([]V2Sample, AIAttackerDatasetStats, error) {
	seed := opts.Seed
	if seed == 0 {
		seed = 2026
	}
	stride := opts.EvalStride
	if stride == 0 {
		stride = defaultAIAttackerEvalStride
	}
	minPkts := opts.MinPackets
	if minPkts == 0 {
		minPkts = defaultAIAttackerMinPackets
	}
	maxPerSide := opts.MaxSamplesPerSide
	if maxPerSide == 0 {
		maxPerSide = defaultAIAttackerMaxSamplesPerSide
	}

	var attackIPMap map[string]int
	if len(opts.AttackSrcIPs) > 0 {
		attackIPMap = make(map[string]int, len(opts.AttackSrcIPs))
		for _, rawIP := range opts.AttackSrcIPs {
			trimmed := strings.TrimSpace(rawIP)
			if trimmed == "" {
				continue
			}
			parsed := net.ParseIP(trimmed)
			if parsed == nil {
				return nil, AIAttackerDatasetStats{}, fmt.Errorf("invalid attack source IP %q", rawIP)
			}
			attackIPMap[parsed.String()] = AIAttackerClassAttacker
		}
		if len(attackIPMap) == 0 {
			return nil, AIAttackerDatasetStats{}, fmt.Errorf("attack source IP list is empty")
		}
	}

	var (
		stats            AIAttackerDatasetStats
		pcapAttackSlices [][]V2Sample
		pcapBenignSlices [][]V2Sample
		pcapAttackTotal  int
		pcapBenignTotal  int
		datasetBuckets   [V2OutDim][]V2Sample
	)

	// 1. Extract attacker PCAP/PCAPNG captures (with optional ingress-only IP filters).
	for _, p := range opts.AttackPcapPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pOpts := PcapExtractOptions{
			Label:         AIAttackerClassAttacker,
			IncludeSrcIPs: opts.OnlySrcIPs,
			IncludeDstIPs: opts.OnlyDstIPs,
			EvalStride:    stride,
			MinPackets:    minPkts,
			IncludeSyn5:   opts.IncludeSyn5,
			MaxBytes:      opts.PcapMaxBytes,
		}
		if len(attackIPMap) > 0 {
			// Mixed capture: only AttackSrcIPs are ai_attacker (1); all others are benign_web (0).
			pOpts.Label = AIAttackerClassBenign
			pOpts.LabelBySrcIP = attackIPMap
		}
		rep, err := ExtractPcapFile(p, pOpts)
		if err != nil {
			return nil, stats, fmt.Errorf("extract attack pcap %s: %w", p, err)
		}
		if len(rep.Samples) == 0 {
			return nil, stats, fmt.Errorf("attack pcap %s emitted 0 flow samples (packets_read=%d flows=%d min_packets=%d)",
				p, rep.PacketsRead, rep.FlowsTracked, minPkts)
		}
		var fileAtk, fileBen []V2Sample
		for _, s := range rep.Samples {
			if s.Label == AIAttackerClassAttacker {
				fileAtk = append(fileAtk, s)
			} else {
				fileBen = append(fileBen, s)
			}
		}
		if len(fileAtk) > 0 {
			pcapAttackSlices = append(pcapAttackSlices, fileAtk)
			pcapAttackTotal += len(fileAtk)
		}
		if len(fileBen) > 0 {
			pcapBenignSlices = append(pcapBenignSlices, fileBen)
			pcapBenignTotal += len(fileBen)
		}
	}
	if len(opts.AttackPcapPaths) > 0 && pcapAttackTotal == 0 {
		return nil, stats, fmt.Errorf("attack pcaps matched 0 ai_attacker flow samples (check --attack-ips / --only-src-ips / --only-dst-ips)")
	}

	// 2. Extract optional benign baseline PCAP/PCAPNG captures.
	for _, p := range opts.BenignPcapPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		rep, err := ExtractPcapFile(p, PcapExtractOptions{
			Label:         AIAttackerClassBenign,
			IncludeDstIPs: opts.OnlyDstIPs,
			EvalStride:    stride,
			MinPackets:    minPkts,
			IncludeSyn5:   opts.IncludeSyn5,
			MaxBytes:      opts.PcapMaxBytes,
		})
		if err != nil {
			return nil, stats, fmt.Errorf("extract benign pcap %s: %w", p, err)
		}
		if len(rep.Samples) == 0 {
			return nil, stats, fmt.Errorf("benign pcap %s emitted 0 flow samples (packets_read=%d flows=%d min_packets=%d)",
				p, rep.PacketsRead, rep.FlowsTracked, minPkts)
		}
		pcapBenignSlices = append(pcapBenignSlices, rep.Samples)
		pcapBenignTotal += len(rep.Samples)
	}

	// 3. Load optional pre-extracted CSV/JSON/JSONL dataset using AIAttackerClassNames.
	if strings.TrimSpace(opts.DatasetPath) != "" {
		scale := opts.DatasetScale
		if strings.TrimSpace(scale) == "" {
			scale = ScaleNone
		}
		dsSamples, sc, err := LoadV2Dataset(opts.DatasetPath, DatasetOptions{
			Format:   opts.DatasetFormat,
			Scale:    scale,
			Labels:   AIAttackerClassNames[:],
			MaxBytes: opts.DatasetMaxBytes,
		})
		if err != nil {
			return nil, stats, err
		}
		stats.DatasetLoaded = len(dsSamples)
		scCopy := sc
		stats.Scaler = &scCopy
		for _, s := range dsSamples {
			datasetBuckets[s.Label] = append(datasetBuckets[s.Label], s)
		}
		// Guard against accidentally training on a single-class label-0 CSV without any attack rows.
		if pcapAttackTotal == 0 && len(datasetBuckets[AIAttackerClassAttacker]) == 0 {
			otherAttacks := 0
			for c := 2; c < V2OutDim; c++ {
				otherAttacks += len(datasetBuckets[c])
			}
			if otherAttacks == 0 {
				return nil, stats, fmt.Errorf("dataset %s contains %d benign_web (label 0) samples and 0 ai_attacker (label 1) samples; pass --attack-pcap directly or re-extract with `v2-extract-pcap --label ai_attacker`",
					opts.DatasetPath, len(datasetBuckets[AIAttackerClassBenign]))
			}
		}
	}

	stats.AttackPcapExtracted = pcapAttackTotal
	stats.BenignPcapExtracted = pcapBenignTotal

	// 4. Apply per-file balanced early-preserving timeline sampling to real PCAP & dataset slices.
	keptAttack, attackRemainder := sampleFlowTimelineMulti(pcapAttackSlices, maxPerSide)
	stats.AttackPcapKept = len(keptAttack)
	stats.FullAttackEvalPool = attackRemainder

	keptBenign, _ := sampleFlowTimelineMulti(pcapBenignSlices, maxPerSide)
	stats.BenignPcapKept = len(keptBenign)

	var combined [V2OutDim][]V2Sample
	combined[AIAttackerClassAttacker] = append(combined[AIAttackerClassAttacker], keptAttack...)
	combined[AIAttackerClassBenign] = append(combined[AIAttackerClassBenign], keptBenign...)
	for c := 0; c < V2OutDim; c++ {
		if len(datasetBuckets[c]) == 0 {
			continue
		}
		dsKept, dsRem := sampleFlowTimeline(datasetBuckets[c], maxPerSide)
		combined[c] = append(combined[c], dsKept...)
		if c == AIAttackerClassAttacker && len(stats.FullAttackEvalPool) == 0 && len(dsRem) > 0 {
			stats.FullAttackEvalPool = dsRem
		}
	}

	// 5. If no real attack samples were provided, generate synthetic ai_attacker flows.
	if len(combined[AIAttackerClassAttacker]) == 0 {
		nSynAtk := opts.SyntheticAttack
		if nSynAtk <= 0 {
			nSynAtk = defaultAIAttackerSyntheticCount
		}
		combined[AIAttackerClassAttacker] = generateAIAttackerSyntheticSamples(seed+29, nSynAtk)
		stats.SyntheticAttack = len(combined[AIAttackerClassAttacker])
	}

	// 6. Auto-balance benign counterexamples when real benign data is missing or sparse,
	//    so single-PCAP attacker captures never produce an all-drop degenerate model.
	if opts.SyntheticBenign >= 0 {
		targetBenign := opts.SyntheticBenign
		if targetBenign == 0 {
			// Match attack sample count (at least 400) for clean class balance.
			targetBenign = len(combined[AIAttackerClassAttacker])
			if targetBenign < defaultAIAttackerSyntheticCount {
				targetBenign = defaultAIAttackerSyntheticCount
			}
		}
		need := targetBenign - len(combined[AIAttackerClassBenign])
		if need > 0 {
			synBenign := GenerateBenignFlowDataset(seed+11, need)
			combined[AIAttackerClassBenign] = append(combined[AIAttackerClassBenign], synBenign...)
			stats.SyntheticBenign = len(synBenign)
		}
	}
	if len(combined[AIAttackerClassBenign]) == 0 {
		return nil, stats, fmt.Errorf("ai_attacker dataset has 0 benign_web samples; provide --benign-pcap or enable synthetic benign counterexamples")
	}

	// 7. Optionally include flow-calibrated background attack classes 2..7.
	if opts.IncludeOtherAttacks {
		perOther := len(combined[AIAttackerClassAttacker]) / 4
		if perOther < 120 {
			perOther = 120
		}
		if perOther > 300 {
			perOther = 300
		}
		bg := generateAIAttackerBackgroundAttacks(seed+47, perOther)
		for _, s := range bg {
			if len(combined[s.Label]) == 0 {
				combined[s.Label] = append(combined[s.Label], s)
			} else if len(combined[s.Label]) < perOther {
				combined[s.Label] = append(combined[s.Label], s)
			}
		}
	}

	var all []V2Sample
	for c := 0; c < V2OutDim; c++ {
		stats.ClassCounts[c] = len(combined[c])
		if c >= 2 {
			stats.OtherAttackSamples += len(combined[c])
		}
		all = append(all, combined[c]...)
	}
	stats.TotalSamples = len(all)

	rng := rand.New(rand.NewSource(seed + 71))
	rng.Shuffle(len(all), func(i, j int) {
		all[i], all[j] = all[j], all[i]
	})
	return all, stats, nil
}

// TrainV2AIAttacker builds a defensive ai_attacker dataset (from PCAPs, CSV/JSON/JSONL,
// and/or flow-calibrated synthetic traffic), trains a 64->32->16->8 residual GELU MLP,
// quantizes it to INT8 for inline XDP enforcement, and evaluates attack recall and benign FP.
func TrainV2AIAttacker(opts AIAttackerTrainOptions) (AIAttackerTrainReport, error) {
	seed := opts.Seed
	if seed == 0 {
		seed = 2026
	}
	epochs := opts.Epochs
	if epochs <= 0 {
		epochs = 220
	}
	splitRatio := opts.SplitRatio
	if splitRatio == 0 {
		splitRatio = 0.8
	}

	all, stats, err := BuildAIAttackerDataset(opts)
	if err != nil {
		return AIAttackerTrainReport{}, err
	}
	trainSet, testSet, err := SplitV2Dataset(all, splitRatio, seed)
	if err != nil {
		return AIAttackerTrainReport{}, err
	}
	baseRep, err := TrainV2OnDataset(seed, epochs, trainSet, testSet)
	if err != nil {
		return AIAttackerTrainReport{}, err
	}

	evalSet := testSet
	if len(evalSet) == 0 {
		evalSet = trainSet
	}

	luts := DefaultV2LUTs()

	var atkTotal, atkExact, atkBlocked int
	var benTotal, benFP int
	for _, s := range evalSet {
		_, pred, _ := baseRep.Model.Forward(s.Features, luts)
		switch s.Label {
		case AIAttackerClassAttacker:
			atkTotal++
			if int(pred) == AIAttackerClassAttacker {
				atkExact++
			}
			if (AIAttackerFullPolicyMask & (uint32(1) << pred)) != 0 {
				atkBlocked++
			}
		case AIAttackerClassBenign:
			benTotal++
			if pred != AIAttackerClassBenign {
				benFP++
			}
		}
	}

	// For binary benign_web vs ai_attacker models, expand EvalSubset up to 8 per class (16 total)
	// so --out-samples provides a balanced 16-sample verification set for v2-send.
	if !opts.IncludeOtherAttacks && len(baseRep.EvalSubset) < 16 {
		expanded := make([]V2Sample, 0, 16)
		counts := [V2OutDim]int{}
		for _, s := range evalSet {
			if counts[s.Label] < 8 && len(expanded) < 16 {
				expanded = append(expanded, s)
				counts[s.Label]++
			}
		}
		baseRep.EvalSubset = expanded
	}

	rep := AIAttackerTrainReport{
		V2TrainReport:         baseRep,
		DataType:              DatasetTypeAIAttacker,
		ClassNames:            AIAttackerClassNames,
		RecommendedPolicyMask: AIAttackerPolicyMask,
		FullPolicyMask:        AIAttackerFullPolicyMask,
		DatasetStats:          stats,
		TrainingDataset:       all,
	}
	if atkTotal > 0 {
		rep.AttackRecall = float64(atkExact) / float64(atkTotal)
		rep.AttackBlockedRate = float64(atkBlocked) / float64(atkTotal)
	}
	if benTotal > 0 {
		rep.BenignFalsePositive = float64(benFP) / float64(benTotal)
	}

	if len(stats.FullAttackEvalPool) > 0 {
		poolExact := 0
		for _, s := range stats.FullAttackEvalPool {
			_, pred, _ := baseRep.Model.Forward(s.Features, luts)
			if int(pred) == AIAttackerClassAttacker {
				poolExact++
			}
		}
		rep.FullPcapAttackEvalN = len(stats.FullAttackEvalPool)
		rep.FullPcapAttackRecall = float64(poolExact) / float64(len(stats.FullAttackEvalPool))
	}

	return rep, nil
}
