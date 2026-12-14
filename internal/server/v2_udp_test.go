package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func makeSeparableV2Model(t *testing.T) nn.V2Model {
	t.Helper()
	var fw nn.FloatV2Weights
	for c := 0; c < nn.V2OutDim; c++ {
		for k := 0; k < 8; k++ {
			fw.W1[c*4][c*8+k] = 0.8
		}
		fw.W2[c*2][c*4] = 0.9
		fw.W3[c][c*2] = 1.6
	}
	rep, err := nn.QuantizeV2(fw, nil)
	if err != nil {
		t.Fatalf("QuantizeV2: %v", err)
	}
	return rep.Model
}

func makeClassVec(c int) [nn.V2InDim]int8 {
	var x [nn.V2InDim]int8
	for i := range x {
		x[i] = -10
	}
	for k := 0; k < 8; k++ {
		x[c*8+k] = 100
	}
	return x
}

func TestV2UDPServerFullProtocolAndAuth(t *testing.T) {
	k0, k1, err := wire.ParseHexKey128("102030405060708090a0b0c0d0e0f001")
	if err != nil {
		t.Fatalf("ParseHexKey128: %v", err)
	}
	m0 := makeSeparableV2Model(t)
	luts := nn.DefaultV2LUTs()

	srv, err := ListenV2UDP("127.0.0.1:0", V2UDPConfig{
		Models:        map[uint8]nn.V2Model{0: m0},
		AuthK0:        k0,
		AuthK1:        k1,
		PolicyMask:    1 << 1, // drop class 1
		InlineEnforce: false,
		EvalStride:    8,
		ConfThreshold: 80,
	})
	if err != nil {
		t.Fatalf("ListenV2UDP: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	cl, err := client.DialV2(srv.Addr(), 150*time.Millisecond, 1, 1)
	if err != nil {
		t.Fatalf("DialV2: %v", err)
	}
	defer cl.Close()

	// 1. Ping & Stats
	pingRep, err := cl.ExchangeContext(ctx, wire.NewV2Ping(cl.NextSeq(), 0))
	if err != nil {
		t.Fatalf("OP_PING: %v", err)
	}
	_, slot, maxM := pingRep.Frame.DecodePing()
	if slot != 0 || maxM != wire.V2MaxModels || pingRep.Frame.Body[11] != 8 || pingRep.Frame.Body[12] != 80 {
		t.Fatalf("unexpected ping: slot=%d max=%d body=%v", slot, maxM, pingRep.Frame.Body[:13])
	}

	// 2. Single infer + 4x batch infer bit-exact parity
	x0 := makeClassVec(0)
	x1 := makeClassVec(1)
	x2 := makeClassVec(2)
	x3 := makeClassVec(3)
	infRep, err := cl.ExchangeContext(ctx, wire.NewV2Infer(cl.NextSeq(), 0, x2))
	if err != nil {
		t.Fatalf("OP_INFER: %v", err)
	}
	item := infRep.Frame.DecodeInferResults()[0]
	wantL, wantP, wantC := m0.Forward(x2, luts)
	if item.Logits != wantL || item.PredClass != wantP || item.Confidence != wantC || item.PredClass != 2 {
		t.Fatalf("infer mismatch: got=%+v want=(%v,%d,%d)", item, wantL, wantP, wantC)
	}

	batchRep, err := cl.ExchangeContext(ctx, wire.NewV2BatchInfer(cl.NextSeq(), 0, [][nn.V2InDim]int8{x0, x1, x2, x3}))
	if err != nil {
		t.Fatalf("OP_BATCH_INFER: %v", err)
	}
	items := batchRep.Frame.DecodeInferResults()
	if len(items) != 4 {
		t.Fatalf("expected 4 batch items, got %d", len(items))
	}
	for i, vec := range [][nn.V2InDim]int8{x0, x1, x2, x3} {
		wl, wp, wc := m0.Forward(vec, luts)
		if items[i].Logits != wl || items[i].PredClass != wp || items[i].Confidence != wc {
			t.Fatalf("batch[%d] mismatch: got=%+v want=(%v,%d,%d)", i, items[i], wl, wp, wc)
		}
	}

	// 3. Policy enforce: class 0 allowed, class 1 dropped
	if _, err := cl.ExchangeContext(ctx, wire.NewV2PolicyEnforce(cl.NextSeq(), 0, x0)); err != nil {
		t.Fatalf("OP_POLICY_ENFORCE allow class 0: %v", err)
	}
	fastCl, err := client.DialV2(srv.Addr(), 40*time.Millisecond, 0, 100)
	if err != nil {
		t.Fatalf("DialV2 fastCl: %v", err)
	}
	defer fastCl.Close()
	if _, err := fastCl.ExchangeContext(ctx, wire.NewV2PolicyEnforce(fastCl.NextSeq(), 0, x1)); err == nil {
		t.Fatal("expected OP_POLICY_ENFORCE drop on class 1, got reply")
	}

	// 4. Authenticated OP_POLICY_SET + reply MAC + replay rejection + wrong-key rejection
	polReq := wire.NewV2PolicySet(cl.NextSeq(), 0, k0, k1, 1, 1<<2, true, 4, 95, 0)
	polRep, err := cl.ExchangeContext(ctx, polReq)
	if err != nil {
		t.Fatalf("OP_POLICY_SET: %v", err)
	}
	if !wire.VerifyV2ReplyMAC32(k0, k1, polRep.Frame) {
		t.Fatal("OP_POLICY_SET reply MAC verification failed")
	}
	if polRep.Frame.Body[0] != 1 || polRep.Frame.Body[1] != 4 || polRep.Frame.Body[2] != 95 {
		t.Fatalf("unexpected policy_set reply body: %v", polRep.Frame.Body[:4])
	}
	// Replay of update_seq=1 must be dropped
	if _, err := fastCl.ExchangeContext(ctx, wire.NewV2PolicySet(fastCl.NextSeq(), 0, k0, k1, 1, 0, false, 8, 80, 0)); err == nil {
		t.Fatal("expected replay rejection on duplicate update_seq=1")
	}
	// Wrong key must be dropped
	if _, err := fastCl.ExchangeContext(ctx, wire.NewV2PolicySet(fastCl.NextSeq(), 0, k0^1, k1, 2, 0, false, 8, 80, 0)); err == nil {
		t.Fatal("expected wrong-key rejection")
	}

	// 5. Authenticated OP_WEIGHT_DELTA flips active_slot 0 -> 1 and shifts neuron 7 bias
	var dw3 [16]int8
	wdRep, err := cl.ExchangeContext(ctx, wire.NewV2WeightDelta(cl.NextSeq(), 0, k0, k1, 2, 7, dw3, 500000))
	if err != nil {
		t.Fatalf("OP_WEIGHT_DELTA: %v", err)
	}
	if !wire.VerifyV2ReplyMAC32(k0, k1, wdRep.Frame) {
		t.Fatal("OP_WEIGHT_DELTA reply MAC verification failed")
	}
	if wdRep.Frame.Body[0] != 1 || wdRep.Frame.Body[1] != 7 {
		t.Fatalf("unexpected weight_delta reply: slot=%d neuron=%d", wdRep.Frame.Body[0], wdRep.Frame.Body[1])
	}
	postDelta, err := cl.ExchangeContext(ctx, wire.NewV2Infer(cl.NextSeq(), 0, x0))
	if err != nil {
		t.Fatalf("post-delta infer: %v", err)
	}
	postItem := postDelta.Frame.DecodeInferResults()[0]
	if postItem.ActiveSlot != 1 || postItem.PredClass != 7 {
		t.Fatalf("expected active_slot=1 and pred=7 after huge bias boost, got slot=%d pred=%d logits=%v",
			postItem.ActiveSlot, postItem.PredClass, postItem.Logits)
	}

	// 6. Authenticated OP_FLOW_RESET + SwapModel + Stats
	frRep, err := cl.ExchangeContext(ctx, wire.NewV2FlowReset(cl.NextSeq(), 0, k0, k1, 3, net.IPv4(10, 0, 0, 1)))
	if err != nil {
		t.Fatalf("OP_FLOW_RESET: %v", err)
	}
	if !wire.VerifyV2ReplyMAC32(k0, k1, frRep.Frame) || frRep.Frame.Body[0] != 1 {
		t.Fatalf("unexpected OP_FLOW_RESET reply")
	}
	newSlot, err := srv.SwapModel(0, m0)
	if err != nil || newSlot != 0 {
		t.Fatalf("SwapModel: slot=%d err=%v", newSlot, err)
	}
	stRep, err := cl.ExchangeContext(ctx, wire.NewV2Stats(cl.NextSeq(), 0))
	if err != nil {
		t.Fatalf("OP_STATS: %v", err)
	}
	st := stRep.Frame.DecodeStats()
	if st.PolicyDrop < 1 || st.WeightUpdate != 1 || st.TailCalls == 0 {
		t.Fatalf("unexpected in-band stats: %+v", st)
	}
	if srv.Stats().AuthFail < 2 {
		t.Fatalf("expected >=2 auth_fail, got %d", srv.Stats().AuthFail)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve exit: %v", err)
	}
}

func TestV2UDPServerIPv6Loopback(t *testing.T) {
	m0 := makeSeparableV2Model(t)
	srv, err := ListenV2UDP("[::1]:0", V2UDPConfig{
		Models: map[uint8]nn.V2Model{0: m0},
	})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable on host: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	cl, err := client.DialV2(srv.Addr(), 150*time.Millisecond, 1, 1)
	if err != nil {
		t.Fatalf("DialV2([::1]): %v", err)
	}
	defer cl.Close()

	x3 := makeClassVec(3)
	rep, err := cl.ExchangeContext(ctx, wire.NewV2Infer(cl.NextSeq(), 0, x3))
	if err != nil {
		t.Fatalf("IPv6 OP_INFER: %v", err)
	}
	item := rep.Frame.DecodeInferResults()[0]
	if item.PredClass != 3 {
		t.Fatalf("expected pred=3 over IPv6, got %d", item.PredClass)
	}
}

func TestV2UDPServerZeroDowntimeKeyRotation(t *testing.T) {
	m0 := makeSeparableV2Model(t)
	k0Old, k1Old := uint64(0x1111222233334444), uint64(0x5555666677778888)
	k0New, k1New := uint64(0xAAAABBBBCCCCDDDD), uint64(0x123456789ABCDEF0)

	srv, err := ListenV2UDP("127.0.0.1:0", V2UDPConfig{
		Models: map[uint8]nn.V2Model{0: m0},
		AuthK0: k0Old,
		AuthK1: k1Old,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	cl, err := client.DialV2(srv.Addr(), 150*time.Millisecond, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	// Rotate to new key while preserving old key in grace slot
	if err := srv.RotateAuthKey(k0New, k1New, true); err != nil {
		t.Fatalf("RotateAuthKey(keepPrev=true): %v", err)
	}
	// Old-key control frame MUST succeed during grace window, with reply signed by NEW key
	repOld, err := cl.ExchangeContext(ctx, wire.NewV2PolicySet(cl.NextSeq(), 0, k0Old, k1Old, 1, 0x06, true, 4, 90, 0))
	if err != nil {
		t.Fatalf("old key rejected during grace window: %v", err)
	}
	if !wire.VerifyV2ReplyMAC32(k0New, k1New, repOld.Frame) {
		t.Fatal("expected reply during grace window to be signed with new active key")
	}
	// New-key control frame MUST succeed
	repNew, err := cl.ExchangeContext(ctx, wire.NewV2PolicySet(cl.NextSeq(), 0, k0New, k1New, 2, 0x04, false, 8, 80, 0))
	if err != nil {
		t.Fatalf("new key rejected after rotation: %v", err)
	}
	if !wire.VerifyV2ReplyMAC32(k0New, k1New, repNew.Frame) {
		t.Fatal("expected new-key reply MAC to verify")
	}
	// Clear grace slot -> old key MUST now be rejected
	if err := srv.RotateAuthKey(k0New, k1New, false); err != nil {
		t.Fatalf("RotateAuthKey(keepPrev=false): %v", err)
	}
	if _, err := cl.ExchangeContext(ctx, wire.NewV2PolicySet(cl.NextSeq(), 0, k0Old, k1Old, 3, 0x02, true, 4, 90, 0)); err == nil {
		t.Fatal("expected old key to be rejected after clearing grace slot")
	}
	if srv.Stats().AuthFail == 0 {
		t.Fatal("expected AuthFail > 0 after old key rejected post-grace")
	}
}
