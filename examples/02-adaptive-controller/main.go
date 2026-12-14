// Example 02: Closed-loop SipHash-2-4 authenticated adaptive controller using pkg/syn4ps3.
// Runs self-hosted (cross-OS via ListenV2UDP) by default, or targets any live v2-serve / v2-serve-udp endpoint via --addr.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

func main() {
	addr := flag.String("addr", "", "optional live v2 server addr; empty self-hosts ListenV2UDP")
	modelPath := flag.String("model", "testdata/v2_weights_0.json", "v2 quantized model JSON")
	samplesPath := flag.String("samples", "testdata/v2_samples.json", "v2 labeled samples JSON")
	authKeyFile := flag.String("auth-key-file", "", "128-bit SipHash-2-4 hex key file (required when --addr is set)")
	modelID := flag.Uint("model-id", 0, "target v2 model slot (0..7)")
	flag.Parse()

	model, err := syn4ps3.LoadV2Model(*modelPath)
	if err != nil {
		log.Fatalf("LoadV2Model: %v", err)
	}
	samples, err := syn4ps3.LoadV2Samples(*samplesPath)
	if err != nil {
		log.Fatalf("LoadV2Samples: %v", err)
	}

	// Pick one benign_web (class 0) and one c2_beacon (class 5) sample for the demo.
	var benignSample, c2Sample syn4ps3.V2Sample
	haveBenign, haveC2 := false, false
	for _, s := range samples {
		if s.Label == 0 && !haveBenign {
			benignSample = s
			haveBenign = true
		}
		if s.Label == 5 && !haveC2 {
			c2Sample = s
			haveC2 = true
		}
	}
	if !haveBenign || !haveC2 {
		log.Fatalf("samples %q missing class 0 or class 5", *samplesPath)
	}

	var k0, k1 uint64
	if *authKeyFile != "" {
		k0, k1, err = syn4ps3.LoadKeyFile(*authKeyFile)
		if err != nil {
			log.Fatalf("LoadKeyFile: %v", err)
		}
	} else if *addr != "" {
		log.Fatal("--addr requires --auth-key-file matching the target server")
	} else {
		_, k0, k1, err = syn4ps3.GenerateKey128()
		if err != nil {
			log.Fatalf("GenerateKey128: %v", err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mid := uint8(*modelID)
	targetAddr := *addr
	if targetAddr == "" {
		// Initial policy blocks only burst_ddos (1) and port_scan (2), allowing c2_beacon (5).
		srv, err := syn4ps3.ListenV2UDP("127.0.0.1:0", syn4ps3.V2UDPConfig{
			Models:        map[uint8]syn4ps3.V2Model{mid: model},
			AuthK0:        k0,
			AuthK1:        k1,
			PolicyMask:    (1 << 1) | (1 << 2),
			InlineEnforce: false,
			EvalStride:    8,
			ConfThreshold: 80,
		})
		if err != nil {
			log.Fatalf("ListenV2UDP: %v", err)
		}
		defer srv.Close()
		go func() { _ = srv.Serve(ctx) }()
		targetAddr = srv.Addr()
		fmt.Printf("[ex02] self-hosted V2UDPServer at %s (ephemeral 128-bit SipHash-2-4 key)\n", targetAddr)
	} else {
		fmt.Printf("[ex02] targeting live v2 server at %s\n", targetAddr)
	}

	cl, err := syn4ps3.DialV2(targetAddr, 200*time.Millisecond, 1, 1)
	if err != nil {
		log.Fatalf("DialV2: %v", err)
	}
	defer cl.Close()

	// 1. Observe baseline state and verify c2_beacon is initially allowed by policy_mask=0x06.
	ping0, err := syn4ps3.PingV2(ctx, cl, mid)
	if err != nil {
		log.Fatalf("PingV2: %v", err)
	}
	fmt.Printf("[ex02] 1/5 baseline ping: slot=%d inline=%v stride=%d conf_th=%d rtt=%s\n",
		ping0.ActiveSlot, ping0.InlineEnforce, ping0.EvalStride, ping0.ConfThreshold, ping0.RTT.Round(time.Microsecond))

	baseC2, _, err := syn4ps3.PolicyEnforceV2(ctx, cl, mid, c2Sample.Features)
	if err != nil {
		log.Fatalf("baseline PolicyEnforceV2(c2_beacon): %v", err)
	}
	fmt.Printf("[ex02]     baseline c2_beacon allowed: pred=%d(%s) conf=%d/255 logit[5]=%d\n",
		baseC2.PredClass, syn4ps3.V2ClassNames[baseC2.PredClass], baseC2.Confidence, baseC2.Logits[5])

	// 2. Decide & Act: tighten policy via authenticated OP_POLICY_SET to block class 5 (c2_beacon).
	newMask := uint32((1 << 1) | (1 << 2) | (1 << 5))
	polRes, err := syn4ps3.PolicySetV2(ctx, cl, mid, k0, k1, 1, newMask, true, 4, 110, mid)
	if err != nil {
		log.Fatalf("PolicySetV2: %v", err)
	}
	fmt.Printf("[ex02] 2/5 SipHash OP_POLICY_SET verified: mask=0x%x inline=%v stride=%d conf_th=%d rtt=%s\n",
		newMask, polRes.InlineEnforce, polRes.EvalStride, polRes.ConfThreshold, polRes.RTT.Round(time.Microsecond))

	// Confirm benign_web still passes while c2_beacon is now silently dropped.
	if item, _, err := syn4ps3.PolicyEnforceV2(ctx, cl, mid, benignSample.Features); err != nil {
		log.Fatalf("benign_web unexpectedly dropped: %v", err)
	} else {
		fmt.Printf("[ex02]     post-policy benign_web allowed: pred=%d(%s) conf=%d/255\n",
			item.PredClass, syn4ps3.V2ClassNames[item.PredClass], item.Confidence)
	}
	fastCl, err := syn4ps3.DialV2(targetAddr, 50*time.Millisecond, 0, 500)
	if err != nil {
		log.Fatalf("DialV2 fastCl: %v", err)
	}
	defer fastCl.Close()
	if item, _, err := syn4ps3.PolicyEnforceV2(ctx, fastCl, mid, c2Sample.Features); err == nil {
		log.Fatalf("expected c2_beacon drop after PolicySetV2, got reply pred=%d", item.PredClass)
	}
	fmt.Printf("[ex02]     post-policy c2_beacon dropped silently (policy_mask=0x%x)\n", newMask)

	// 3. Online adaptation: apply SipHash-authenticated OP_WEIGHT_DELTA to boost neuron 5 sensitivity.
	var dw3 [syn4ps3.V2H2Dim]int8
	for j := range dw3 {
		dw3[j] = 2
	}
	wdRes, err := syn4ps3.WeightDeltaV2(ctx, cl, mid, k0, k1, 2, 5, dw3, 4096)
	if err != nil {
		log.Fatalf("WeightDeltaV2: %v", err)
	}
	fmt.Printf("[ex02] 3/5 SipHash OP_WEIGHT_DELTA verified: atomic slot flip %d -> %d (neuron=%d, rtt=%s)\n",
		ping0.ActiveSlot, wdRes.NewSlot, wdRes.Neuron, wdRes.RTT.Round(time.Microsecond))

	afterC2, _, err := syn4ps3.InferV2(ctx, cl, mid, c2Sample.Features)
	if err != nil {
		log.Fatalf("post-delta InferV2: %v", err)
	}
	fmt.Printf("[ex02]     post-delta c2_beacon score: slot=%d pred=%d(%s) conf=%d/255 logit[5]=%d (was %d)\n",
		afterC2.ActiveSlot, afterC2.PredClass, syn4ps3.V2ClassNames[afterC2.PredClass],
		afterC2.Confidence, afterC2.Logits[5], baseC2.Logits[5])

	// 4. Replay defense proof: replaying update_seq=2 must be silently rejected.
	if _, err := syn4ps3.WeightDeltaV2(ctx, fastCl, mid, k0, k1, 2, 5, dw3, 4096); err == nil {
		log.Fatal("security violation: duplicate update_seq=2 was accepted")
	}
	fmt.Printf("[ex02] 4/5 replay guard verified: duplicate update_seq=2 rejected\n")

	// 5. Next monotonic sequence (update_seq=3) succeeds via OP_FLOW_RESET.
	frRTT, err := syn4ps3.FlowResetV2(ctx, cl, mid, k0, k1, 3, net.IPv4(198, 51, 100, 42))
	if err != nil {
		log.Fatalf("FlowResetV2: %v", err)
	}
	st, _, err := syn4ps3.StatsV2(ctx, cl, mid)
	if err != nil {
		log.Fatalf("StatsV2: %v", err)
	}
	fmt.Printf("[ex02] 5/5 SipHash OP_FLOW_RESET verified (rtt=%s) | stats: rx_valid=%d tx_ok=%d policy_drop=%d weight_upd=%d\n",
		frRTT.Round(time.Microsecond), st.RxValid, st.TxOK, st.PolicyDrop, st.WeightUpdate)
}
