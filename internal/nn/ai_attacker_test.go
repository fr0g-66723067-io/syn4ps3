package nn

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func buildEthIPv4TCP(srcIP, dstIP net.IP, sport, dport uint16, payloadLen int) []byte {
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
	tcp[12] = 5 << 4 // 20-byte TCP header
	buf.Write(tcp)
	return buf.Bytes()
}

func buildAIAttackerTestPcap(attackIP, benignIP net.IP, includeAttack, includeBenign bool) []byte {
	var pcap bytes.Buffer
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], dltEthernet)
	pcap.Write(ghdr[:])

	dst := net.IPv4(10, 99, 42, 20)
	ports := []uint16{18002, 18006, 18003, 18004, 18443, 18005, 18080, 22, 80, 443, 8000, 8443, 9000, 62311}

	if includeAttack {
		tsUs := uint64(1700000000) * 1_000_000
		for i := 0; i < 600; i++ {
			// Bimodal AI-agent cadence: fast tool bursts + occasional reasoning pause.
			if i > 0 {
				if i%32 == 0 {
					tsUs += 45_000
				} else {
					tsUs += 250
				}
			}
			dport := ports[i%len(ports)]
			pkt := buildEthIPv4TCP(attackIP, dst, uint16(40000+(i%1000)), dport, 24+(i%40))
			appendPcapRec(&pcap, binary.LittleEndian, uint32(tsUs/1_000_000), uint32(tsUs%1_000_000), pkt)
		}
	}
	if includeBenign {
		tsUs := uint64(1700000100) * 1_000_000
		for i := 0; i < 400; i++ {
			if i > 0 {
				tsUs += 25_000
			}
			// Steady single-port HTTPS traffic.
			pkt := buildEthIPv4TCP(benignIP, dst, 52000, 443, 600+(i%500))
			appendPcapRec(&pcap, binary.LittleEndian, uint32(tsUs/1_000_000), uint32(tsUs%1_000_000), pkt)
		}
	}
	return pcap.Bytes()
}

func TestAIAttackerTaxonomyAndStringLabelPreservation(t *testing.T) {
	if AIAttackerClassNames[AIAttackerClassBenign] != "benign_web" {
		t.Fatalf("class 0 must be benign_web, got %q", AIAttackerClassNames[AIAttackerClassBenign])
	}
	if AIAttackerClassNames[AIAttackerClassAttacker] != "ai_attacker" {
		t.Fatalf("class 1 must be ai_attacker, got %q", AIAttackerClassNames[AIAttackerClassAttacker])
	}
	if AIAttackerPolicyMask != 0x02 {
		t.Fatalf("expected AIAttackerPolicyMask=0x02, got 0x%x", AIAttackerPolicyMask)
	}

	if dt, err := NormalizeDatasetType("ai-attacker"); err != nil || dt != DatasetTypeAIAttacker {
		t.Fatalf("NormalizeDatasetType(ai-attacker) = %q, %v", dt, err)
	}
	if dt, err := NormalizeDatasetType(""); err != nil || dt != DatasetTypeNetwork {
		t.Fatalf("NormalizeDatasetType('') = %q, %v", dt, err)
	}
	if _, err := NormalizeDatasetType("bogus"); err == nil {
		t.Fatalf("expected error on bogus dataset type")
	}

	for raw, want := range map[string]int{
		"0":           0,
		"1":           1,
		"benign":      0,
		"benign_web":  0,
		"ai_attacker": 1,
		"AI-Attacker": 1,
		"port_scan":   2,
		"burst_ddos":  7,
	} {
		got, err := ParseAIAttackerLabel(raw)
		if err != nil || got != want {
			t.Fatalf("ParseAIAttackerLabel(%q) = (%d, %v), want (%d, nil)", raw, got, err, want)
		}
	}
	if got := V2ClassNameForType(DatasetTypeAIAttacker, 1); got != "ai_attacker" {
		t.Fatalf("V2ClassNameForType(ai_attacker, 1) = %q, want ai_attacker", got)
	}
	if got := V2ClassNameForType(DatasetTypeNetwork, 1); got != "burst_ddos" {
		t.Fatalf("V2ClassNameForType(network, 1) = %q, want burst_ddos", got)
	}

	// Regression guard: string labels "ai_attacker" and "benign_web" MUST preserve canonical
	// indices (benign_web=0, ai_attacker=1) even without explicit DatasetOptions.Labels
	// (alphabetical sorting would otherwise swap them!).
	var csvBuf bytes.Buffer
	for i := 0; i < V2InDim; i++ {
		fmt.Fprintf(&csvBuf, "f%d,", i)
	}
	csvBuf.WriteString("label\n")
	for _, lbl := range []string{"ai_attacker", "benign_web", "ai_attacker"} {
		for i := 0; i < V2InDim; i++ {
			csvBuf.WriteString("0,")
		}
		csvBuf.WriteString(lbl)
		csvBuf.WriteByte('\n')
	}
	samples, sc, err := ParseV2Dataset(csvBuf.Bytes(), "ai.csv", DatasetOptions{Scale: ScaleNone})
	if err != nil {
		t.Fatalf("ParseV2Dataset(ai_attacker string labels): %v", err)
	}
	if len(samples) != 3 || samples[0].Label != 1 || samples[1].Label != 0 || samples[2].Label != 1 {
		t.Fatalf("unexpected canonical label mapping: labels=[%d,%d,%d] scaler.Labels=%v",
			samples[0].Label, samples[1].Label, samples[2].Label, sc.Labels)
	}
}

func TestTrainV2AIAttackerSyntheticAndBenignSafety(t *testing.T) {
	epochs := 180
	if testing.Short() {
		epochs = 40
	}
	rep, err := TrainV2AIAttacker(AIAttackerTrainOptions{
		Seed:   2026,
		Epochs: epochs,
	})
	if err != nil {
		t.Fatalf("TrainV2AIAttacker(synthetic): %v", err)
	}
	t.Logf("synthetic ai_attacker: quant_acc=%.2f%% recall=%.2f%% benign_fp=%.2f%% eval_subset=%d",
		rep.QuantAccuracy*100, rep.AttackRecall*100, rep.BenignFalsePositive*100, len(rep.EvalSubset))
	if rep.AttackRecall < 0.95 {
		t.Fatalf("synthetic ai_attacker recall too low: %.2f%%", rep.AttackRecall*100)
	}
	if rep.BenignFalsePositive > 0.03 {
		t.Fatalf("synthetic benign FP too high: %.2f%%", rep.BenignFalsePositive*100)
	}
	if len(rep.EvalSubset) != 16 {
		t.Fatalf("expected 16 balanced binary eval samples, got %d", len(rep.EvalSubset))
	}

	// Verify multi-class opt-in mode also trains cleanly across all 8 classes.
	multiRep, err := TrainV2AIAttacker(AIAttackerTrainOptions{
		Seed:                2026,
		Epochs:              60,
		IncludeOtherAttacks: true,
	})
	if err != nil {
		t.Fatalf("TrainV2AIAttacker(8-class): %v", err)
	}
	if multiRep.DatasetStats.OtherAttackSamples == 0 || multiRep.AttackBlockedRate < 0.90 {
		t.Fatalf("unexpected 8-class ai_attacker report: other=%d blocked=%.2f%%",
			multiRep.DatasetStats.OtherAttackSamples, multiRep.AttackBlockedRate*100)
	}
}

func TestTrainV2AIAttackerFromPcapMixedAndDataset(t *testing.T) {
	tmp := t.TempDir()
	atkIP := net.IPv4(10, 99, 42, 10)
	benIP := net.IPv4(10, 99, 42, 11)

	atkPcap := filepath.Join(tmp, "attack.pcap")
	benPcap := filepath.Join(tmp, "benign.pcap")
	mixPcap := filepath.Join(tmp, "mixed.pcap")

	atkBytes := buildAIAttackerTestPcap(atkIP, benIP, true, false)
	benBytes := buildAIAttackerTestPcap(atkIP, benIP, false, true)
	mixBytes := buildAIAttackerTestPcap(atkIP, benIP, true, true)

	if err := os.WriteFile(atkPcap, atkBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(benPcap, benBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mixPcap, mixBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify ExtractPcapFile MaxBytes cap enforcement.
	if _, err := ExtractPcapFile(atkPcap, PcapExtractOptions{Label: AIAttackerClassAttacker, MaxBytes: int64(len(atkBytes) - 1)}); err == nil {
		t.Fatalf("expected error when pcap exceeds MaxBytes")
	}
	if rep, err := ExtractPcapFile(atkPcap, PcapExtractOptions{Label: AIAttackerClassAttacker, EvalStride: 4, MinPackets: 4, MaxBytes: int64(len(atkBytes))}); err != nil || len(rep.Samples) == 0 {
		t.Fatalf("ExtractPcapFile exact MaxBytes failed: err=%v n=%d", err, len(rep.Samples))
	}

	// 1. Attacker-only PCAP (auto-augmented with synthetic multi-protocol benign baseline).
	rep1, err := TrainV2AIAttacker(AIAttackerTrainOptions{
		Seed:              2026,
		Epochs:            80,
		AttackPcapPaths:   []string{atkPcap},
		EvalStride:        4,
		MinPackets:        4,
		MaxSamplesPerSide: 120,
	})
	if err != nil {
		t.Fatalf("TrainV2AIAttacker(attack-only pcap): %v", err)
	}
	if rep1.DatasetStats.AttackPcapKept != 120 || rep1.DatasetStats.SyntheticBenign == 0 || rep1.FullPcapAttackEvalN == 0 {
		t.Fatalf("unexpected attack-only stats: %+v", rep1.DatasetStats)
	}
	if rep1.AttackRecall < 0.90 || rep1.BenignFalsePositive > 0.05 || rep1.FullPcapAttackRecall < 0.90 {
		t.Fatalf("attack-only pcap defense below bar: recall=%.2f%% fp=%.2f%% full_pcap=%.2f%%",
			rep1.AttackRecall*100, rep1.BenignFalsePositive*100, rep1.FullPcapAttackRecall*100)
	}

	// Confirm the attack-only model allows unseen real benign PCAP flows with ~0% FP.
	benExtracted, err := ExtractPcapFile(benPcap, PcapExtractOptions{Label: AIAttackerClassBenign, EvalStride: 4, MinPackets: 4})
	if err != nil {
		t.Fatal(err)
	}
	luts := DefaultV2LUTs()
	unseenFP := 0
	for _, s := range benExtracted.Samples {
		if _, pred, _ := rep1.Model.Forward(s.Features, luts); pred != AIAttackerClassBenign {
			unseenFP++
		}
	}
	if unseenFP > 0 {
		t.Fatalf("attack-only model false-positived on %d/%d unseen benign HTTPS PCAP flows", unseenFP, len(benExtracted.Samples))
	}

	// 2. Paired real attack + real benign PCAPs with synthetic benign disabled.
	rep2, err := TrainV2AIAttacker(AIAttackerTrainOptions{
		Seed:            2026,
		Epochs:          80,
		AttackPcapPaths: []string{atkPcap},
		BenignPcapPaths: []string{benPcap},
		SyntheticBenign: -1,
		EvalStride:      4,
		MinPackets:      4,
	})
	if err != nil {
		t.Fatalf("TrainV2AIAttacker(paired pcaps): %v", err)
	}
	if rep2.DatasetStats.SyntheticBenign != 0 || rep2.AttackRecall < 0.95 || rep2.BenignFalsePositive > 0.02 {
		t.Fatalf("paired pcaps failed bar: recall=%.2f%% fp=%.2f%% synth_ben=%d",
			rep2.AttackRecall*100, rep2.BenignFalsePositive*100, rep2.DatasetStats.SyntheticBenign)
	}

	// 3. Mixed PCAP split by AttackSrcIPs.
	rep3, err := TrainV2AIAttacker(AIAttackerTrainOptions{
		Seed:            2026,
		Epochs:          80,
		AttackPcapPaths: []string{mixPcap},
		AttackSrcIPs:    []string{atkIP.String()},
		SyntheticBenign: -1,
		EvalStride:      4,
		MinPackets:      4,
	})
	if err != nil {
		t.Fatalf("TrainV2AIAttacker(mixed pcap): %v", err)
	}
	if rep3.DatasetStats.BenignPcapExtracted == 0 || rep3.DatasetStats.AttackPcapExtracted == 0 || rep3.AttackRecall < 0.95 {
		t.Fatalf("mixed pcap failed: stats=%+v recall=%.2f%%", rep3.DatasetStats, rep3.AttackRecall*100)
	}

	// 4. Reject single-class label-0 CSV with actionable error, accept label-1 CSV with auto benign.
	badCSV := filepath.Join(tmp, "all_benign.csv")
	if err := WriteV2SamplesFormatted(badCSV, DatasetFormatCSV, benExtracted.Samples[:20], false); err != nil {
		t.Fatal(err)
	}
	if _, err := TrainV2AIAttacker(AIAttackerTrainOptions{DatasetPath: badCSV, Epochs: 10}); err == nil {
		t.Fatalf("expected error on single-class label-0 CSV without any ai_attacker samples")
	}

	atkExtracted, err := ExtractPcapFile(atkPcap, PcapExtractOptions{Label: AIAttackerClassAttacker, EvalStride: 4, MinPackets: 4})
	if err != nil {
		t.Fatal(err)
	}
	atkCSV := filepath.Join(tmp, "atk_only.csv")
	if err := WriteV2SamplesFormatted(atkCSV, DatasetFormatCSV, atkExtracted.Samples[:80], false); err != nil {
		t.Fatal(err)
	}
	rep4, err := TrainV2AIAttacker(AIAttackerTrainOptions{DatasetPath: atkCSV, Epochs: 60})
	if err != nil {
		t.Fatalf("TrainV2AIAttacker(atk CSV): %v", err)
	}
	if rep4.DatasetStats.SyntheticBenign == 0 || rep4.AttackRecall < 0.90 {
		t.Fatalf("atk CSV training failed: stats=%+v recall=%.2f%%", rep4.DatasetStats, rep4.AttackRecall*100)
	}

	// 5. Verify per-file balanced timeline sampling and bidirectional ingress-only filtering.
	sSmall := make([]V2Sample, 20)
	sLarge := make([]V2Sample, 500)
	for i := range sSmall {
		sSmall[i] = V2Sample{Label: 1}
		sSmall[i].Features[0] = 11
	}
	for i := range sLarge {
		sLarge[i] = V2Sample{Label: 1}
		sLarge[i].Features[0] = 22
	}
	kept, rem := sampleFlowTimelineMulti([][]V2Sample{sLarge, sSmall}, 100)
	if len(kept) != 100 || len(rem) == 0 {
		t.Fatalf("sampleFlowTimelineMulti: got kept=%d rem=%d want kept=100 rem>0", len(kept), len(rem))
	}
	smallKept := 0
	for _, s := range kept {
		if s.Features[0] == 11 {
			smallKept++
		}
	}
	if smallKept != 20 {
		t.Fatalf("small capture should retain all 20 rows under water-fill quota, got %d", smallKept)
	}

	// Build a bidirectional capture where target replies (10.99.42.20 -> 10.99.42.10) exist,
	// and prove OnlySrcIPs + OnlyDstIPs excludes target replies instead of labeling them benign!
	bidirPcap := filepath.Join(tmp, "bidir.pcap")
	var biBuf bytes.Buffer
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], dltEthernet)
	biBuf.Write(gh[:])
	tgtIP := net.IPv4(10, 99, 42, 20)
	for i := 0; i < 40; i++ {
		appendPcapRec(&biBuf, binary.LittleEndian, 1700000000, uint32(i*400), buildEthIPv4TCP(atkIP, tgtIP, uint16(40000+i), uint16(8000+i), 20))
		appendPcapRec(&biBuf, binary.LittleEndian, 1700000000, uint32(i*400+100), buildEthIPv4TCP(tgtIP, atkIP, uint16(8000+i), uint16(40000+i), 40))
	}
	if err := os.WriteFile(bidirPcap, biBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	_, biStats, err := BuildAIAttackerDataset(AIAttackerTrainOptions{
		AttackPcapPaths: []string{bidirPcap},
		OnlySrcIPs:      []string{atkIP.String()},
		OnlyDstIPs:      []string{tgtIP.String()},
		EvalStride:      4,
		MinPackets:      4,
		SyntheticBenign: 20,
	})
	if err != nil {
		t.Fatalf("BuildAIAttackerDataset(bidir ingress-only): %v", err)
	}
	if biStats.BenignPcapExtracted != 0 || biStats.AttackPcapExtracted != 10 {
		t.Fatalf("expected 10 attack samples and 0 leaked server-reply benign samples, got %+v", biStats)
	}
}
