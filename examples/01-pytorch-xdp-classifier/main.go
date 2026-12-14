// Example 01: Score raw float telemetry against a PyTorch-trained, quantized
// syn4ps3 v2 model over UDP ("SYN5") using BatchInferV2 and PolicyEnforceV2.
package main

import (
	"context"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

func loadRawCSV(path string, labels []string) ([][]float64, []int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	labelIdx := make(map[string]int, len(labels))
	for i, name := range labels {
		labelIdx[name] = i
	}

	r := csv.NewReader(f)
	rows, err := r.ReadAll()
	if err != nil {
		return nil, nil, err
	}
	var feats [][]float64
	var ys []int
	for rowNum, row := range rows {
		if len(row) != syn4ps3.V2InDim+1 {
			continue
		}
		if rowNum == 0 {
			if _, err := strconv.ParseFloat(strings.TrimSpace(row[0]), 64); err != nil {
				continue // skip header
			}
		}
		vec := make([]float64, syn4ps3.V2InDim)
		for i := 0; i < syn4ps3.V2InDim; i++ {
			v, err := strconv.ParseFloat(strings.TrimSpace(row[i]), 64)
			if err != nil {
				return nil, nil, fmt.Errorf("row %d col %d: %w", rowNum, i, err)
			}
			vec[i] = v
		}
		rawLabel := strings.TrimSpace(row[syn4ps3.V2InDim])
		cls, ok := labelIdx[rawLabel]
		if !ok {
			v, err := strconv.Atoi(rawLabel)
			if err != nil {
				return nil, nil, fmt.Errorf("row %d unknown label %q", rowNum, rawLabel)
			}
			cls = v
		}
		feats = append(feats, vec)
		ys = append(ys, cls)
	}
	return feats, ys, nil
}

func main() {
	addr := flag.String("addr", "", "optional live v2 server addr (e.g. XDP v2-serve or v2-serve-udp); empty self-hosts ListenV2UDP")
	modelPath := flag.String("model", "", "quantized v2 model JSON path (required)")
	scalerPath := flag.String("scaler", "", "fitted feature Scaler JSON path (required)")
	csvPath := flag.String("csv", "", "raw float evaluation CSV path (required)")
	modelID := flag.Uint("model-id", 0, "target v2 model slot (0..7)")
	flag.Parse()

	if *modelPath == "" || *scalerPath == "" || *csvPath == "" {
		log.Fatal("usage: example01 --model <xdp.json> --scaler <scaler.json> --csv <calib.csv> [--addr <host:port>]")
	}

	model, err := syn4ps3.LoadV2Model(*modelPath)
	if err != nil {
		log.Fatalf("LoadV2Model: %v", err)
	}
	scaler, err := syn4ps3.LoadScaler(*scalerPath)
	if err != nil {
		log.Fatalf("LoadScaler: %v", err)
	}
	rawFeats, ys, err := loadRawCSV(*csvPath, scaler.Labels)
	if err != nil {
		log.Fatalf("loadRawCSV: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := *addr
	if targetAddr == "" {
		// Drop class 1 (burst_ddos) and class 2 (port_scan) on OP_POLICY_ENFORCE.
		srv, err := syn4ps3.ListenV2UDP("127.0.0.1:0", syn4ps3.V2UDPConfig{
			Models:     map[uint8]syn4ps3.V2Model{uint8(*modelID): model},
			PolicyMask: (1 << 1) | (1 << 2),
		})
		if err != nil {
			log.Fatalf("ListenV2UDP: %v", err)
		}
		defer srv.Close()
		go func() { _ = srv.Serve(ctx) }()
		targetAddr = srv.Addr()
		fmt.Printf("[ex01] self-hosted cross-OS V2UDPServer at %s (policy_mask=0x06: drops burst_ddos & port_scan)\n", targetAddr)
	} else {
		fmt.Printf("[ex01] targeting live syn4ps3 v2 server at %s\n", targetAddr)
	}

	cl, err := syn4ps3.DialV2(targetAddr, 200*time.Millisecond, 1, 1)
	if err != nil {
		log.Fatalf("DialV2: %v", err)
	}
	defer cl.Close()

	ping, err := syn4ps3.PingV2(ctx, cl, uint8(*modelID))
	if err != nil {
		log.Fatalf("PingV2: %v", err)
	}
	fmt.Printf("[ex01] ping ok: active_slot=%d max_models=%d rtt=%s\n", ping.ActiveSlot, ping.MaxModels, ping.RTT.Round(time.Microsecond))

	// Transform raw float telemetry via Scaler and classify in 4x batches (10,752 MACs/pkt).
	luts := syn4ps3.DefaultV2LUTs()
	quantized := make([][syn4ps3.V2InDim]int8, len(rawFeats))
	for i, rf := range rawFeats {
		q, err := scaler.TransformV2(rf)
		if err != nil {
			log.Fatalf("TransformV2[%d]: %v", i, err)
		}
		quantized[i] = q
	}

	correct := 0
	bitExact := 0
	var benignVec, ddosVec [syn4ps3.V2InDim]int8
	haveBenign, haveDDoS := false, false

	for i := 0; i < len(quantized); i += syn4ps3.V2MaxBatch {
		end := i + syn4ps3.V2MaxBatch
		if end > len(quantized) {
			end = len(quantized)
		}
		items, _, err := syn4ps3.BatchInferV2(ctx, cl, uint8(*modelID), quantized[i:end])
		if err != nil {
			log.Fatalf("BatchInferV2[%d:%d]: %v", i, end, err)
		}
		for k, item := range items {
			idx := i + k
			wantL, wantP, wantC := model.Forward(quantized[idx], luts)
			if item.Logits == wantL && item.PredClass == wantP && item.Confidence == wantC {
				bitExact++
			}
			if int(item.PredClass) == ys[idx] {
				correct++
			}
			if ys[idx] == 0 && !haveBenign {
				benignVec = quantized[idx]
				haveBenign = true
			}
			if ys[idx] == 1 && !haveDDoS {
				ddosVec = quantized[idx]
				haveDDoS = true
			}
		}
	}

	fmt.Printf("[ex01] 4x batched scoring: accuracy=%d/%d (%.2f%%) bit_exact=%d/%d\n",
		correct, len(quantized), 100.0*float64(correct)/float64(len(quantized)), bitExact, len(quantized))
	if bitExact != len(quantized) {
		log.Fatalf("bit-exact parity mismatch: %d/%d", bitExact, len(quantized))
	}

	// Verify inline policy enforcement: benign_web allowed, burst_ddos silently dropped.
	if haveBenign {
		item, rtt, err := syn4ps3.PolicyEnforceV2(ctx, cl, uint8(*modelID), benignVec)
		if err != nil {
			log.Fatalf("expected benign_web to pass policy, got err: %v", err)
		}
		fmt.Printf("[ex01] policy allow verified: pred=%d(%s) conf=%d/255 rtt=%s\n",
			item.PredClass, syn4ps3.V2ClassNames[item.PredClass], item.Confidence, rtt.Round(time.Microsecond))
	}
	if haveDDoS {
		dropCl, err := syn4ps3.DialV2(targetAddr, 50*time.Millisecond, 0, 500)
		if err != nil {
			log.Fatalf("DialV2 dropCl: %v", err)
		}
		defer dropCl.Close()
		if item, _, err := syn4ps3.PolicyEnforceV2(ctx, dropCl, uint8(*modelID), ddosVec); err == nil {
			log.Fatalf("expected burst_ddos to be dropped by policy, got reply pred=%d", item.PredClass)
		}
		fmt.Printf("[ex01] policy drop verified: burst_ddos (class 1) dropped silently (XDP_DROP semantics)\n")
	}

	st, _, err := syn4ps3.StatsV2(ctx, cl, uint8(*modelID))
	if err != nil {
		log.Fatalf("StatsV2: %v", err)
	}
	fmt.Printf("[ex01] server stats: rx_valid=%d tx_ok=%d policy_drop=%d tail_calls=%d\n",
		st.RxValid, st.TxOK, st.PolicyDrop, st.TailCalls)
}
