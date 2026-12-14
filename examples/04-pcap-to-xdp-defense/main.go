// Example 04: Score PCAPNG-extracted flows against a PyTorch QAT quantized v2 model
// over UDP ("SYN5"), verify PolicyEnforceV2 drops on attack classes, and scrape /metrics.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

func main() {
	addr := flag.String("addr", "", "target v2-serve / v2-serve-udp UDP address (required)")
	metricsURL := flag.String("metrics-url", "", "optional Prometheus /metrics URL to scrape after scoring")
	modelPath := flag.String("model", "", "quantized v2 model JSON path (required)")
	datasetPath := flag.String("dataset", "", "PCAP-extracted CSV/JSONL dataset path (required)")
	flag.Parse()

	if *addr == "" || *modelPath == "" || *datasetPath == "" {
		log.Fatal("usage: example04 --addr <host:port> --model <xdp.json> --dataset <flows.csv> [--metrics-url http://.../metrics]")
	}

	model, err := syn4ps3.LoadV2Model(*modelPath)
	if err != nil {
		log.Fatalf("LoadV2Model: %v", err)
	}
	samples, _, err := syn4ps3.LoadV2Dataset(*datasetPath, syn4ps3.DatasetOptions{})
	if err != nil {
		log.Fatalf("LoadV2Dataset: %v", err)
	}

	ctx := context.Background()
	cl, err := syn4ps3.DialV2(*addr, 200*time.Millisecond, 1, 1)
	if err != nil {
		log.Fatalf("DialV2: %v", err)
	}
	defer cl.Close()

	luts := syn4ps3.DefaultV2LUTs()
	correct, bitExact := 0, 0
	var benign, ddos, scan syn4ps3.V2Sample
	var hasB, hasD, hasS bool

	for i := 0; i < len(samples); i += syn4ps3.V2MaxBatch {
		end := i + syn4ps3.V2MaxBatch
		if end > len(samples) {
			end = len(samples)
		}
		batch := make([][syn4ps3.V2InDim]int8, end-i)
		for k := range batch {
			batch[k] = samples[i+k].Features
		}
		items, _, err := syn4ps3.BatchInferV2(ctx, cl, 0, batch)
		if err != nil {
			log.Fatalf("BatchInferV2: %v", err)
		}
		for k, item := range items {
			s := samples[i+k]
			wl, wp, wc := model.Forward(s.Features, luts)
			if item.Logits == wl && item.PredClass == wp && item.Confidence == wc {
				bitExact++
			}
			if int(item.PredClass) == s.Label {
				correct++
			}
			switch s.Label {
			case 0:
				benign, hasB = s, true
			case 1:
				ddos, hasD = s, true
			case 2:
				scan, hasS = s, true
			}
		}
	}

	fmt.Printf("[ex04] 4x batched PCAPNG flow scoring: accuracy=%d/%d (%.2f%%) bit_exact=%d/%d\n",
		correct, len(samples), 100.0*float64(correct)/float64(len(samples)), bitExact, len(samples))
	if bitExact != len(samples) || correct < len(samples)*9/10 {
		log.Fatalf("unexpected scoring result: correct=%d/%d bit_exact=%d/%d", correct, len(samples), bitExact, len(samples))
	}

	// Verify policy enforcement: benign allowed, burst_ddos & port_scan dropped.
	if hasB {
		item, rtt, err := syn4ps3.PolicyEnforceV2(ctx, cl, 0, benign.Features)
		if err != nil {
			log.Fatalf("benign_web unexpectedly dropped: %v", err)
		}
		fmt.Printf("[ex04] policy ALLOW verified: pred=%d(%s) conf=%d/255 rtt=%s\n",
			item.PredClass, syn4ps3.V2ClassNames[item.PredClass], item.Confidence, rtt.Round(time.Microsecond))
	}

	dropCl, err := syn4ps3.DialV2(*addr, 50*time.Millisecond, 0, 500)
	if err != nil {
		log.Fatalf("DialV2 dropCl: %v", err)
	}
	defer dropCl.Close()
	if hasD {
		if item, _, err := syn4ps3.PolicyEnforceV2(ctx, dropCl, 0, ddos.Features); err == nil {
			log.Fatalf("expected burst_ddos drop, got pred=%d", item.PredClass)
		}
		fmt.Println("[ex04] policy DROP verified: burst_ddos dropped silently")
	}
	if hasS {
		if item, _, err := syn4ps3.PolicyEnforceV2(ctx, dropCl, 0, scan.Features); err == nil {
			log.Fatalf("expected port_scan drop, got pred=%d", item.PredClass)
		}
		fmt.Println("[ex04] policy DROP verified: port_scan dropped silently")
	}

	if *metricsURL != "" {
		resp, err := http.Get(*metricsURL)
		if err != nil {
			log.Fatalf("scrape %s: %v", *metricsURL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		fmt.Printf("[ex04] scraped Prometheus %s (HTTP %d):\n", *metricsURL, resp.StatusCode)
		for _, line := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(line, "syn4ps3_v2_rx_valid_total{") ||
				strings.HasPrefix(line, "syn4ps3_v2_tx_ok_total{") ||
				strings.HasPrefix(line, "syn4ps3_v2_policy_drop_total{") ||
				strings.HasPrefix(line, "syn4ps3_v2_tail_calls_total{") {
				fmt.Printf("  %s\n", line)
			}
		}
	}
}
