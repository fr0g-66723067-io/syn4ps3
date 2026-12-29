//go:build linux

package bpf

import (
	"encoding/binary"
	"net"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestXDPV2TailCallSuite(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipping kernel v2 BPF_PROG_TEST_RUN test (requires root/CAP_BPF)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	// Wire tail-call stages and LUTs
	zero := uint32(0)
	luts := nn.DefaultV2LUTs()
	bluts := v2LutsToBPF(luts)
	if err := objs.V2LutMap.Update(&zero, &bluts, ebpf.UpdateAny); err != nil {
		t.Fatalf("populate V2LutMap: %v", err)
	}
	for idx, p := range map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	} {
		fd := uint32(p.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			t.Fatalf("wire V2Progs[%d]: %v", idx, err)
		}
	}

	// Train two distinct v2 models (model_id=0 and model_id=1)
	rep0, err := nn.TrainV2AndQuantize(2026, 80)
	if err != nil {
		t.Fatalf("TrainV2 0: %v", err)
	}
	rep1, err := nn.TrainV2AndQuantize(9999, 80)
	if err != nil {
		t.Fatalf("TrainV2 1: %v", err)
	}

	m0Idx := uint32(0)
	bm0 := v2ModelToBPF(rep0.Model)
	if err := objs.V2ModelMap.Update(&m0Idx, &bm0, ebpf.UpdateAny); err != nil {
		t.Fatalf("init model 0: %v", err)
	}
	m1Idx := uint32(2) // model_id=1, slot 0
	bm1 := v2ModelToBPF(rep1.Model)
	if err := objs.V2ModelMap.Update(&m1Idx, &bm1, ebpf.UpdateAny); err != nil {
		t.Fatalf("init model 1: %v", err)
	}

	k0, k1, err := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if err != nil {
		t.Fatalf("ParseHexKey128: %v", err)
	}
	// Set policy_mask on model 0 to drop class 1 (burst_ddos)
	c0Key := uint32(0)
	c0Val := xdpv2V2ModelCtrl{
		ActiveSlot:    0,
		PolicyMask:    1 << 1,
		InlineEnforce: 0,
		EvalStride:    8,
		ConfThreshold: 80,
		InlineModelId: 0,
		AuthK0:        k0,
		AuthK1:        k1,
	}
	if err := objs.V2CtrlMap.Update(&c0Key, &c0Val, ebpf.UpdateAny); err != nil {
		t.Fatalf("init ctrl 0: %v", err)
	}
	c1Key := uint32(1)
	c1Val := xdpv2V2ModelCtrl{ActiveSlot: 0, PolicyMask: 0, AuthK0: k0, AuthK1: k1}
	if err := objs.V2CtrlMap.Update(&c1Key, &c1Val, ebpf.UpdateAny); err != nil {
		t.Fatalf("init ctrl 1: %v", err)
	}

	srcMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	srcIP := net.IPv4(10, 99, 4, 1)
	dstIP := net.IPv4(10, 99, 4, 2)

	runPkt := func(frame wire.V2Frame) (uint32, []byte) {
		pkt := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 41000, wire.V2DefaultPort, frame.MarshalBinary())
		ret, out, err := objs.XdpV2Entry.Test(pkt)
		if err != nil {
			t.Fatalf("XdpV2Entry.Test failed: %v", err)
		}
		return ret, out
	}

	// 1. OP_PING
	ret, out := runPkt(wire.NewV2Ping(1, 0))
	if ret != xdpTx {
		t.Fatalf("OP_PING: ret=%d want XDP_TX", ret)
	}
	// Verify IPv4 + full 272-byte UDP checksum!
	if cs := checksum16(out[14:34]); cs != 0 {
		t.Fatalf("v2 IPv4 checksum invalid: 0x%04x", cs)
	}
	udpCopy := append([]byte(nil), out[34:]...)
	gotCS := binary.BigEndian.Uint16(udpCopy[6:8])
	udpCopy[6], udpCopy[7] = 0, 0
	if wantCS := udpChecksum(out[26:30], out[30:34], udpCopy); gotCS != wantCS {
		t.Fatalf("v2 UDP checksum mismatch: got 0x%04x want 0x%04x", gotCS, wantCS)
	}
	resp, err := wire.UnmarshalV2(out[42:])
	if err != nil || resp.Ack != 1 || resp.Opcode != (wire.V2OpPing|wire.V2OpRespBit) {
		t.Fatalf("OP_PING resp invalid: %+v err=%v", resp, err)
	}
	ktime, _, maxM := resp.DecodePing()
	if ktime == 0 || maxM != wire.V2MaxModels {
		t.Fatalf("OP_PING body invalid: ktime=%d maxM=%d", ktime, maxM)
	}

	// 2. OP_INFER on model 0 AND model 1 -> bit-exact 3-layer GELU + residual + softmax confidence!
	s0 := rep0.EvalSubset[0]
	ret, out = runPkt(wire.NewV2Infer(2, 0, s0.Features))
	if ret != xdpTx {
		t.Fatalf("OP_INFER model 0: ret=%d want XDP_TX", ret)
	}
	resp, err = wire.UnmarshalV2(out[42:])
	if err != nil {
		t.Fatalf("UnmarshalV2 infer: %v", err)
	}
	item0 := resp.DecodeInferResults()[0]
	wantOut0, wantPred0, wantConf0 := rep0.Model.Forward(s0.Features, luts)
	if item0.Logits != wantOut0 || item0.PredClass != wantPred0 || item0.Confidence != wantConf0 {
		t.Fatalf("OP_INFER model 0 mismatch: kernel=(%v,%d,%d) ref=(%v,%d,%d)",
			item0.Logits, item0.PredClass, item0.Confidence, wantOut0, wantPred0, wantConf0)
	}

	ret, out = runPkt(wire.NewV2Infer(3, 1, s0.Features))
	if ret != xdpTx {
		t.Fatalf("OP_INFER model 1: ret=%d want XDP_TX", ret)
	}
	resp, _ = wire.UnmarshalV2(out[42:])
	item1 := resp.DecodeInferResults()[0]
	wantOut1, wantPred1, wantConf1 := rep1.Model.Forward(s0.Features, luts)
	if item1.Logits != wantOut1 || item1.PredClass != wantPred1 || item1.Confidence != wantConf1 {
		t.Fatalf("OP_INFER model 1 mismatch: kernel=(%v,%d,%d) ref=(%v,%d,%d)",
			item1.Logits, item1.PredClass, item1.Confidence, wantOut1, wantPred1, wantConf1)
	}

	// 3. OP_BATCH_INFER with 4 vectors (10,752 MACs across 12 tail calls in ONE packet!)
	batchIn := [][wire.V2InDim]int8{
		rep0.EvalSubset[0].Features,
		rep0.EvalSubset[1].Features,
		rep0.EvalSubset[2].Features,
		rep0.EvalSubset[3].Features,
	}
	ret, out = runPkt(wire.NewV2BatchInfer(4, 0, batchIn))
	if ret != xdpTx {
		t.Fatalf("OP_BATCH_INFER: ret=%d want XDP_TX", ret)
	}
	resp, _ = wire.UnmarshalV2(out[42:])
	bItems := resp.DecodeInferResults()
	if len(bItems) != 4 {
		t.Fatalf("expected 4 batch results, got %d", len(bItems))
	}
	for i := 0; i < 4; i++ {
		wo, wp, wc := rep0.Model.Forward(batchIn[i], luts)
		if bItems[i].Logits != wo || bItems[i].PredClass != wp || bItems[i].Confidence != wc {
			t.Fatalf("batch[%d] mismatch: kernel=(%v,%d,%d) ref=(%v,%d,%d)",
				i, bItems[i].Logits, bItems[i].PredClass, bItems[i].Confidence, wo, wp, wc)
		}
	}

	// 4. OP_POLICY_ENFORCE: class 1 sample MUST return XDP_DROP; class 0 sample MUST return XDP_TX!
	var cls0Sample, cls1Sample nn.V2Sample
	for _, s := range rep0.EvalSubset {
		_, p, _ := rep0.Model.Forward(s.Features, luts)
		if p == 0 {
			cls0Sample = s
		}
		if p == 1 {
			cls1Sample = s
		}
	}
	ret, _ = runPkt(wire.NewV2PolicyEnforce(5, 0, cls1Sample.Features))
	if ret != xdpDrop {
		t.Fatalf("OP_POLICY_ENFORCE class 1: got ret=%d want XDP_DROP (%d)", ret, xdpDrop)
	}
	ret, _ = runPkt(wire.NewV2PolicyEnforce(6, 0, cls0Sample.Features))
	if ret != xdpTx {
		t.Fatalf("OP_POLICY_ENFORCE class 0: got ret=%d want XDP_TX (%d)", ret, xdpTx)
	}

	// 5. SipHash-2-4 OP_WEIGHT_DELTA: wrong key -> XDP_DROP; tampered payload -> XDP_DROP; valid key -> atomic slot flip; replay -> XDP_DROP!
	var dw3 [16]int8
	ret, _ = runPkt(wire.NewV2WeightDelta(7, 0, k0^1, k1, 1, 7, dw3, 50000))
	if ret != xdpDrop {
		t.Fatalf("wrong SipHash key delta: got ret=%d want XDP_DROP", ret)
	}
	tampered := wire.NewV2WeightDelta(7, 0, k0, k1, 1, 7, dw3, 50000)
	tampered.Body[30] ^= 0x01 // flip 1 bit after signing
	ret, _ = runPkt(tampered)
	if ret != xdpDrop {
		t.Fatalf("tampered SipHash delta: got ret=%d want XDP_DROP", ret)
	}
	// Valid SipHash-2-4 signed delta forces class 7 to win for cls0Sample!
	ret, out = runPkt(wire.NewV2WeightDelta(8, 0, k0, k1, 1, 7, dw3, 500000))
	if ret != xdpTx {
		t.Fatalf("valid SipHash delta: got ret=%d want XDP_TX", ret)
	}
	resp, _ = wire.UnmarshalV2(out[42:])
	if resp.Body[0] != 1 { // new active_slot == 1
		t.Fatalf("expected active_slot=1 after delta, got %d", resp.Body[0])
	}
	// Replay of update_seq=1 must be dropped!
	ret, _ = runPkt(wire.NewV2WeightDelta(9, 0, k0, k1, 1, 7, dw3, 500000))
	if ret != xdpDrop {
		t.Fatalf("replayed delta seq: got ret=%d want XDP_DROP", ret)
	}
	// Inference on cls0Sample now predicts class 7 due to in-band online bias delta!
	ret, out = runPkt(wire.NewV2Infer(10, 0, cls0Sample.Features))
	if ret != xdpTx {
		t.Fatalf("post-delta infer: ret=%d want XDP_TX", ret)
	}
	resp, _ = wire.UnmarshalV2(out[42:])
	afterItem := resp.DecodeInferResults()[0]
	if afterItem.PredClass != 7 || afterItem.ActiveSlot != 1 {
		t.Fatalf("expected post-delta pred=7 slot=1, got pred=%d slot=%d logits=%v",
			afterItem.PredClass, afterItem.ActiveSlot, afterItem.Logits)
	}

	// 6. SipHash-2-4 OP_POLICY_SET & OP_FLOW_RESET
	ret, out = runPkt(wire.NewV2PolicySet(11, 0, k0, k1, 2, 0x06, true, 6, 60, 0))
	if ret != xdpTx {
		t.Fatalf("OP_POLICY_SET: got ret=%d want XDP_TX", ret)
	}
	resp, _ = wire.UnmarshalV2(out[42:])
	if resp.Body[0] != 1 || resp.Body[1] != 6 || resp.Body[2] != 60 {
		t.Fatalf("OP_POLICY_SET resp mismatch: %v", resp.Body[:4])
	}
	ret, out = runPkt(wire.NewV2FlowReset(12, 0, k0, k1, 3, srcIP))
	if ret != xdpTx {
		t.Fatalf("OP_FLOW_RESET: got ret=%d want XDP_TX", ret)
	}

	// 7. Full-frame 256B SipHash-2-4 OP_SWARM_INTENT: tampered tail operand byte -> XDP_DROP; valid -> XDP_TX!
	swarmOp, _ := wire.EncodeBinaryOperand([]byte("a.bin"), []byte("ok"))
	badSwarm := wire.NewV2SwarmIntent(13, 0, k0, k1, 4, 50505, 0, nn.EncodeLatentIntent(nn.SwarmActFSWrite, 0, 0), swarmOp)
	badSwarm.Body[wire.SwarmOperandOffset+2] ^= 0x01 // tamper operand byte beyond byte 40!
	ret, _ = runPkt(badSwarm)
	if ret != xdpDrop {
		t.Fatalf("tampered tail operand OP_SWARM_INTENT: got ret=%d want XDP_DROP", ret)
	}
	goodSwarm := wire.NewV2SwarmIntent(14, 0, k0, k1, 4, 50505, 0, nn.EncodeLatentIntent(nn.SwarmActFSWrite, 0, 0), swarmOp)
	ret, out = runPkt(goodSwarm)
	if ret != xdpTx {
		t.Fatalf("valid OP_SWARM_INTENT: got ret=%d want XDP_TX", ret)
	}
	resp, _ = wire.UnmarshalV2(out[42:])
	if !wire.VerifyV2ReplyMAC32(k0, k1, resp) {
		t.Fatalf("OP_SWARM_INTENT ACK failed SipHash-2-4 reply verification")
	}
	_, dispatched, _ := resp.DecodeSwarmIntentAck()
	if !dispatched {
		t.Fatalf("expected OP_SWARM_INTENT dispatched=true")
	}

	// 8. OP_PLUGIN_EXEC on empty slot -> graceful V2_PLUGIN_NOT_LOADED (0xFE) with signed reply MAC
	ret, out = runPkt(wire.NewV2PluginExec(15, 0, k0, k1, 5, 0, []byte("probe")))
	if ret != xdpTx {
		t.Fatalf("unloaded OP_PLUGIN_EXEC: got ret=%d want XDP_TX", ret)
	}
	resp, _ = wire.UnmarshalV2(out[42:])
	if resp.Body[0] != wire.V2PluginNotLoaded {
		t.Fatalf("expected V2PluginNotLoaded (0xfe), got 0x%02x", resp.Body[0])
	}
	if !wire.VerifyV2ReplyMAC32(k0, k1, resp) {
		t.Fatalf("OP_PLUGIN_EXEC fallback reply failed SipHash-2-4 reply verification")
	}

	// 9. VerifyV2All + VerifyPluginsAll kernel verifier proofs (8 v2+plugin programs)
	vrep, err := VerifyV2All()
	if err != nil || len(vrep.Programs) != 4 {
		t.Fatalf("VerifyV2All failed: rep=%+v err=%v", vrep, err)
	}
	prep, err := VerifyPluginsAll()
	if err != nil || len(prep.Programs) != 4 {
		t.Fatalf("VerifyPluginsAll failed: rep=%+v err=%v", prep, err)
	}
}

func TestXDPV2HardeningAndPluginsProgTestRun(t *testing.T) {
	if !hasBPFVerifyCap() {
		t.Skip("requires root or CAP_BPF for BPF_PROG_TEST_RUN")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	zero := uint32(0)
	luts := v2LutsToBPF(nn.DefaultV2LUTs())
	if err := objs.V2LutMap.Update(&zero, &luts, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for idx, prog := range map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	} {
		fd := uint32(prog.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}

	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	ctrl := xdpv2V2ModelCtrl{ActiveSlot: 0, EvalStride: 8, ConfThreshold: 60, AuthK0: k0, AuthK1: k1}
	if err := objs.V2CtrlMap.Update(&zero, &ctrl, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	// Load all 4 plugin modules into v2_plugins[0..3] sharing v2_plugin_cfg_map/v2_ctrl_map/v2_runtime_map.
	pspec, err := loadXdpplug()
	if err != nil {
		t.Fatalf("loadXdpplug: %v", err)
	}
	var plugProgs []*ebpf.Program
	defer func() {
		for _, p := range plugProgs {
			_ = p.Close()
		}
	}()
	for slot, modName := range AvailablePlugins {
		minSpec := &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				xdpplugMapV2PluginCfgMap: pspec.Maps[xdpplugMapV2PluginCfgMap].Copy(),
				xdpplugMapV2CtrlMap:      pspec.Maps[xdpplugMapV2CtrlMap].Copy(),
				xdpplugMapV2RuntimeMap:   pspec.Maps[xdpplugMapV2RuntimeMap].Copy(),
			},
			Programs:  map[string]*ebpf.ProgramSpec{modName: pspec.Programs[modName].Copy()},
			ByteOrder: pspec.ByteOrder,
		}
		coll, err := ebpf.NewCollectionWithOptions(minSpec, ebpf.CollectionOptions{
			MapReplacements: map[string]*ebpf.Map{
				xdpplugMapV2PluginCfgMap: objs.V2PluginCfgMap,
				xdpplugMapV2CtrlMap:      objs.V2CtrlMap,
				xdpplugMapV2RuntimeMap:   objs.V2RuntimeMap,
			},
		})
		if err != nil {
			t.Fatalf("load plugin %s: %v", modName, err)
		}
		cloned, err := coll.Programs[modName].Clone()
		coll.Close()
		if err != nil {
			t.Fatal(err)
		}
		plugProgs = append(plugProgs, cloned)
		s := uint32(slot)
		cfg := xdpv2V2PluginCfg{Active: 1, Param0: 0x5A, Param1: 0}
		if modName == xdpplugProgModPatternGuard {
			cfg.Param0 = 0x7f454c46
		}
		if err := objs.V2PluginCfgMap.Update(&s, &cfg, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		fd := uint32(cloned.FD())
		if err := objs.V2Plugins.Update(&s, &fd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}

	const xdpPass = 2
	const xdpTx = 3
	const xdpDrop = 1
	srcMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	srcIP := net.IPv4(10, 99, 4, 1)
	dstIP := net.IPv4(10, 99, 4, 2)
	runRaw := func(pkt []byte) (uint32, []byte) {
		ret, out, err := objs.XdpV2Entry.Test(pkt)
		if err != nil {
			t.Fatalf("XdpV2Entry.Test: %v", err)
		}
		return ret, out
	}

	// 1. Exercise all 4 loaded plugins via OP_PLUGIN_EXEC and verify signed reply MACs.
	for slot := uint8(0); slot < 4; slot++ {
		payload := []byte("SYN4PS3-TEST-PAYLOAD-\x7fELF-1234567890")
		f := wire.NewV2PluginExec(uint32(10+slot), 0, k0, k1, uint32(slot+1), slot, payload)
		ret, out := runRaw(buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, f.MarshalBinary()))
		if ret != xdpTx {
			t.Fatalf("plugin slot %d (%s): got ret=%d want XDP_TX", slot, AvailablePlugins[slot], ret)
		}
		resp, err := wire.UnmarshalV2(out[42:])
		if err != nil {
			t.Fatalf("unmarshal plugin slot %d reply: %v", slot, err)
		}
		if resp.Body[0] == wire.V2PluginNotLoaded || !wire.VerifyV2ReplyMAC32(k0, k1, resp) {
			t.Fatalf("plugin slot %d invalid reply: status=0x%02x mac_ok=%v", slot, resp.Body[0], wire.VerifyV2ReplyMAC32(k0, k1, resp))
		}
	}

	// 2. Sliding replay window: out-of-order seq=10 after seq=12 succeeds, exact duplicate seq=10 drops!
	f12 := wire.NewV2PolicySet(20, 0, k0, k1, 12, 0x06, false, 8, 80, 0)
	if ret, _ := runRaw(buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, f12.MarshalBinary())); ret != xdpTx {
		t.Fatalf("seq=12 expected XDP_TX, got %d", ret)
	}
	f10 := wire.NewV2PolicySet(21, 0, k0, k1, 10, 0x06, false, 8, 80, 0)
	if ret, _ := runRaw(buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, f10.MarshalBinary())); ret != xdpTx {
		t.Fatalf("out-of-order seq=10 within 64-entry window expected XDP_TX, got %d", ret)
	}
	if ret, _ := runRaw(buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, f10.MarshalBinary())); ret != xdpDrop {
		t.Fatalf("duplicate seq=10 expected XDP_DROP, got %d", ret)
	}

	// 3. Forged Hop-2 OP_SWARM_FORWARD (hop=1 without valid V2_DOMAIN_FWD MAC) MUST be dropped.
	var forgedFwd wire.V2Frame
	forgedFwd.Magic = wire.V2Magic
	forgedFwd.Version = wire.V2Version
	forgedFwd.Opcode = wire.V2OpSwarmForward
	forgedFwd.Seq = 30
	forgedFwd.Body[2] = 1 // hop=1 claiming to come from Hop-1 peer
	if ret, _ := runRaw(buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, forgedFwd.MarshalBinary())); ret != xdpDrop {
		t.Fatalf("forged Hop-2 OP_SWARM_FORWARD expected XDP_DROP, got %d", ret)
	}

	// 4. Broadcast dstIP (255.255.255.255) and fragmented IPv4 must XDP_PASS (never amplify/reflect).
	pingRaw := wire.NewV2Ping(31, 0).MarshalBinary()
	bcastPkt := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, net.IPv4(255, 255, 255, 255), 45000, wire.V2DefaultPort, pingRaw)
	if ret, _ := runRaw(bcastPkt); ret != xdpPass {
		t.Fatalf("broadcast dstIP expected XDP_PASS, got %d", ret)
	}
	fragPkt := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, pingRaw)
	fragPkt[14+6] = 0x20 // set MF (More Fragments) bit in IPv4 frag_off
	if ret, _ := runRaw(fragPkt); ret != xdpPass {
		t.Fatalf("fragmented IPv4 expected XDP_PASS, got %d", ret)
	}
}

func TestXDPV2BYODatasetAndQuantizedParity(t *testing.T) {
	if !hasBPFVerifyCap() {
		t.Skip("requires root or CAP_BPF for BPF_PROG_TEST_RUN")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}

	// 1. Train a v2 model from a custom BYO float CSV dataset (with maxabs scaling).
	var csvBuf []byte
	for c := 0; c < nn.V2OutDim; c++ {
		for n := 0; n < 8; n++ {
			for i := 0; i < nn.V2InDim; i++ {
				if i >= c*8 && i < (c+1)*8 {
					csvBuf = append(csvBuf, []byte("500.5,")...)
				} else {
					csvBuf = append(csvBuf, []byte("-120.25,")...)
				}
			}
			csvBuf = append(csvBuf, byte('0'+c), '\n')
		}
	}
	samples, sc, err := nn.ParseV2Dataset(csvBuf, "byo.csv", nn.DatasetOptions{})
	if err != nil || sc.Mode != nn.ScaleMaxAbs {
		t.Fatalf("ParseV2Dataset: err=%v mode=%s", err, sc.Mode)
	}
	tr, te, err := nn.SplitV2Dataset(samples, 0.75, 42)
	if err != nil {
		t.Fatalf("SplitV2Dataset: %v", err)
	}
	byoRep, err := nn.TrainV2OnDataset(42, 40, tr, te)
	if err != nil {
		t.Fatalf("TrainV2OnDataset: %v", err)
	}

	// 2. Also quantize external float weights with ReLU-only (UseGELU=false, UseResidual=false).
	var fw nn.FloatV2Weights
	fFalse := false
	fw.UseGELU = &fFalse
	fw.UseResidual = &fFalse
	for c := 0; c < nn.V2OutDim; c++ {
		for k := 0; k < 8; k++ {
			fw.W1[c*4][c*8+k] = 0.75
		}
		fw.W2[c*2][c*4] = 0.85
		fw.W3[c][c*2] = 1.4
	}
	extRep, err := nn.QuantizeV2(fw, te)
	if err != nil {
		t.Fatalf("QuantizeV2(ReLU): %v", err)
	}

	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	zero := uint32(0)
	luts := nn.DefaultV2LUTs()
	bluts := v2LutsToBPF(luts)
	if err := objs.V2LutMap.Update(&zero, &bluts, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for idx, prog := range map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	} {
		fd := uint32(prog.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}

	// Slot 0 (model_id=0): BYO-dataset trained GELU+Residual model.
	// Slot 2 (model_id=1): External-weight quantized ReLU-only model.
	bm0 := v2ModelToBPF(byoRep.Model)
	if err := objs.V2ModelMap.Update(&zero, &bm0, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	m1Idx := uint32(2)
	bm1 := v2ModelToBPF(extRep.Model)
	if err := objs.V2ModelMap.Update(&m1Idx, &bm1, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for mid := uint32(0); mid <= 1; mid++ {
		ctrl := xdpv2V2ModelCtrl{ActiveSlot: 0}
		if err := objs.V2CtrlMap.Update(&mid, &ctrl, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}

	srcMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	srcIP := net.IPv4(10, 99, 4, 1)
	dstIP := net.IPv4(10, 99, 4, 2)
	const xdpTx = 3

	checkParity := func(modelID uint8, m nn.V2Model, s nn.V2Sample, seq uint32) {
		req := wire.NewV2Infer(seq, modelID, s.Features)
		pkt := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 42000, wire.V2DefaultPort, req.MarshalBinary())
		ret, out, err := objs.XdpV2Entry.Test(pkt)
		if err != nil || ret != xdpTx {
			t.Fatalf("model %d seq %d XdpV2Entry.Test: ret=%d err=%v", modelID, seq, ret, err)
		}
		resp, err := wire.UnmarshalV2(out[42:])
		if err != nil {
			t.Fatalf("UnmarshalV2: %v", err)
		}
		got := resp.DecodeInferResults()[0]
		wantLogits, wantPred, wantConf := m.Forward(s.Features, luts)
		if got.Logits != wantLogits || got.PredClass != wantPred || got.Confidence != wantConf {
			t.Fatalf("kernel/Go parity mismatch on model %d: kernel=(%v,%d,%d) go=(%v,%d,%d)",
				modelID, got.Logits, got.PredClass, got.Confidence, wantLogits, wantPred, wantConf)
		}
	}

	for i, s := range te {
		checkParity(0, byoRep.Model, s, uint32(i+1))
		checkParity(1, extRep.Model, s, uint32(100+i+1))
	}

	// Also prove 4x batched inference bit-exact parity for the BYO-trained model.
	batchIn := [][wire.V2InDim]int8{te[0].Features, te[1].Features, te[2].Features, te[3].Features}
	reqB := wire.NewV2BatchInfer(500, 0, batchIn)
	pktB := buildEthIPv4UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 42000, wire.V2DefaultPort, reqB.MarshalBinary())
	ret, out, err := objs.XdpV2Entry.Test(pktB)
	if err != nil || ret != xdpTx {
		t.Fatalf("batch XdpV2Entry.Test: ret=%d err=%v", ret, err)
	}
	respB, err := wire.UnmarshalV2(out[42:])
	if err != nil {
		t.Fatal(err)
	}
	items := respB.DecodeInferResults()
	if len(items) != 4 {
		t.Fatalf("expected 4 batch results, got %d", len(items))
	}
	for i, got := range items {
		wantLogits, wantPred, wantConf := byoRep.Model.Forward(batchIn[i], luts)
		if got.Logits != wantLogits || got.PredClass != wantPred || got.Confidence != wantConf {
			t.Fatalf("batch[%d] parity mismatch: kernel=(%v,%d,%d) go=(%v,%d,%d)",
				i, got.Logits, got.PredClass, got.Confidence, wantLogits, wantPred, wantConf)
		}
	}
}

func buildEthIPv6UDPPacket(srcMAC, dstMAC [6]byte, srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 14+40+udpLen)
	copy(pkt[0:6], dstMAC[:])
	copy(pkt[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(pkt[12:14], 0x86DD)

	ip6 := pkt[14:54]
	ip6[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(udpLen))
	ip6[6] = 17 // IPPROTO_UDP
	ip6[7] = 64 // hop limit
	copy(ip6[8:24], srcIP.To16())
	copy(ip6[24:40], dstIP.To16())

	udp := pkt[54 : 54+udpLen]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	return pkt
}

func verifyIPv6UDPChecksum(pkt []byte) bool {
	if len(pkt) < 62 {
		return false
	}
	ip6 := pkt[14:54]
	udp := pkt[54:]
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip6[i : i+2]))
	}
	sum += uint32(len(udp))
	sum += 17 // IPPROTO_UDP
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(sum) == 0xFFFF
}

func TestXDPV2IPv6InferBatchPolicyAndFlow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF for BPF_PROG_TEST_RUN")
	}
	_ = rlimit.RemoveMemlock()

	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	l1Idx, l2Idx, l3Idx := uint32(0), uint32(1), uint32(2)
	if err := objs.V2Progs.Update(&l1Idx, uint32(objs.XdpV2Layer1.FD()), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := objs.V2Progs.Update(&l2Idx, uint32(objs.XdpV2Layer2.FD()), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := objs.V2Progs.Update(&l3Idx, uint32(objs.XdpV2Layer3.FD()), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	luts := nn.DefaultV2LUTs()
	z := uint32(0)
	var blut xdpv2V2Luts
	blut.ActLut = luts.ActLUT
	blut.ExpLut = luts.ExpLUT
	if err := objs.V2LutMap.Update(&z, &blut, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	var fw nn.FloatV2Weights
	for c := 0; c < nn.V2OutDim; c++ {
		for k := 0; k < 8; k++ {
			fw.W1[c*4][c*8+k] = 0.8
		}
		fw.W2[c*2][c*4] = 0.9
		fw.W3[c][c*2] = 1.6
	}
	qRep, err := nn.QuantizeV2(fw, nil)
	if err != nil {
		t.Fatal(err)
	}
	bm := v2ModelToBPF(qRep.Model)
	if err := objs.V2ModelMap.Update(&z, &bm, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	ctrl := xdpv2V2ModelCtrl{
		ActiveSlot:    0,
		PolicyMask:    1 << 1, // drop class 1
		EvalStride:    8,
		ConfThreshold: 80,
	}
	if err := objs.V2CtrlMap.Update(&z, &ctrl, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	srcMAC := [6]byte{0x02, 0, 0, 0, 0, 1}
	dstMAC := [6]byte{0x02, 0, 0, 0, 0, 2}
	srcIP := net.ParseIP("fd00:5359:4e35::1")
	dstIP := net.ParseIP("fd00:5359:4e35::2")
	const (
		xdpDrop = 1
		xdpPass = 2
		xdpTx   = 3
	)

	// 1. OP_PING over IPv6 -> XDP_TX + swapped addresses + valid RFC 8200 UDP checksum
	pingPkt := buildEthIPv6UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, wire.NewV2Ping(1, 0).MarshalBinary())
	ret, out, err := objs.XdpV2Entry.Test(pingPkt)
	if err != nil || ret != xdpTx {
		t.Fatalf("IPv6 OP_PING failed: ret=%d err=%v", ret, err)
	}
	if !verifyIPv6UDPChecksum(out) {
		t.Fatal("IPv6 OP_PING reply has invalid RFC 8200 UDP checksum")
	}
	if !net.IP(out[22:38]).Equal(dstIP) || !net.IP(out[38:54]).Equal(srcIP) {
		t.Fatalf("IPv6 addresses not swapped: src=%s dst=%s", net.IP(out[22:38]), net.IP(out[38:54]))
	}
	pingResp, err := wire.UnmarshalV2(out[62:])
	if err != nil || pingResp.Ack != 1 || pingResp.Opcode != (wire.V2OpPing|wire.V2OpRespBit) {
		t.Fatalf("IPv6 OP_PING decode failed: resp=%+v err=%v", pingResp, err)
	}

	// 2. OP_INFER and 4x OP_BATCH_INFER over IPv6 -> bit-exact parity + valid UDP checksum
	makeVec := func(c int) [wire.V2InDim]int8 {
		var x [wire.V2InDim]int8
		for i := range x {
			x[i] = -10
		}
		for k := 0; k < 8; k++ {
			x[c*8+k] = 100
		}
		return x
	}
	x0, x1, x2, x3 := makeVec(0), makeVec(1), makeVec(2), makeVec(3)
	infPkt := buildEthIPv6UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, wire.NewV2Infer(2, 0, x2).MarshalBinary())
	ret, out, err = objs.XdpV2Entry.Test(infPkt)
	if err != nil || ret != xdpTx || !verifyIPv6UDPChecksum(out) {
		t.Fatalf("IPv6 OP_INFER failed: ret=%d csum=%v err=%v", ret, verifyIPv6UDPChecksum(out), err)
	}
	infResp, err := wire.UnmarshalV2(out[62:])
	if err != nil {
		t.Fatal(err)
	}
	got := infResp.DecodeInferResults()[0]
	wl, wp, wc := qRep.Model.Forward(x2, luts)
	if got.Logits != wl || got.PredClass != wp || got.Confidence != wc || got.PredClass != 2 {
		t.Fatalf("IPv6 OP_INFER parity mismatch: got=%+v want=(%v,%d,%d)", got, wl, wp, wc)
	}

	batchPkt := buildEthIPv6UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, wire.NewV2BatchInfer(3, 0, [][wire.V2InDim]int8{x0, x1, x2, x3}).MarshalBinary())
	ret, out, err = objs.XdpV2Entry.Test(batchPkt)
	if err != nil || ret != xdpTx || !verifyIPv6UDPChecksum(out) {
		t.Fatalf("IPv6 OP_BATCH_INFER failed: ret=%d csum=%v err=%v", ret, verifyIPv6UDPChecksum(out), err)
	}
	batchResp, err := wire.UnmarshalV2(out[62:])
	if err != nil {
		t.Fatal(err)
	}
	items := batchResp.DecodeInferResults()
	if len(items) != 4 {
		t.Fatalf("expected 4 IPv6 batch items, got %d", len(items))
	}
	for i, vec := range [][wire.V2InDim]int8{x0, x1, x2, x3} {
		wl, wp, wc := qRep.Model.Forward(vec, luts)
		if items[i].Logits != wl || items[i].PredClass != wp || items[i].Confidence != wc {
			t.Fatalf("IPv6 batch[%d] mismatch", i)
		}
	}

	// 3. OP_POLICY_ENFORCE over IPv6: class 0 allowed (XDP_TX), class 1 dropped (XDP_DROP)
	polAllow := buildEthIPv6UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, wire.NewV2PolicyEnforce(4, 0, x0).MarshalBinary())
	if ret, _, err := objs.XdpV2Entry.Test(polAllow); err != nil || ret != xdpTx {
		t.Fatalf("IPv6 policy allow failed: ret=%d err=%v", ret, err)
	}
	polDrop := buildEthIPv6UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, wire.NewV2PolicyEnforce(5, 0, x1).MarshalBinary())
	if ret, _, err := objs.XdpV2Entry.Test(polDrop); err != nil || ret != xdpDrop {
		t.Fatalf("IPv6 policy drop failed: ret=%d want=%d err=%v", ret, xdpDrop, err)
	}

	// 4. Non-SYN5 IPv6 flow tracking + OP_FLOW_INFER over IPv6
	for i := 0; i < 4; i++ {
		passPkt := buildEthIPv6UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 50000, uint16(8000+i), make([]byte, 64))
		if ret, _, err := objs.XdpV2Entry.Test(passPkt); err != nil || ret != xdpPass {
			t.Fatalf("IPv6 non-SYN5 flow packet %d failed: ret=%d err=%v", i, ret, err)
		}
	}
	flowReq := buildEthIPv6UDPPacket(srcMAC, dstMAC, srcIP, dstIP, 45000, wire.V2DefaultPort, wire.NewV2FlowInfer(6, 0, nil).MarshalBinary())
	ret, out, err = objs.XdpV2Entry.Test(flowReq)
	if err != nil || ret != xdpTx || !verifyIPv6UDPChecksum(out) {
		t.Fatalf("IPv6 OP_FLOW_INFER failed: ret=%d err=%v", ret, err)
	}
	flowResp, err := wire.UnmarshalV2(out[62:])
	if err != nil {
		t.Fatal(err)
	}
	fsumm := flowResp.DecodeFlowSummary()
	if fsumm.Packets != 4 || fsumm.PortChanges != 3 {
		t.Fatalf("IPv6 flow summary mismatch: got pkts=%d port_changes=%d want 4, 3", fsumm.Packets, fsumm.PortChanges)
	}
}

func TestXDPV2DualKeyRotationGrace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF for BPF_PROG_TEST_RUN")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	z := uint32(0)
	luts := nn.DefaultV2LUTs()
	bluts := v2LutsToBPF(luts)
	if err := objs.V2LutMap.Update(&z, &bluts, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	k0Old, k1Old := uint64(0x0102030405060708), uint64(0x1112131415161718)
	k0New, k1New := uint64(0x9988776655443322), uint64(0xFFEEDDCCBBAA0011)
	ctrl := xdpv2V2ModelCtrl{
		ActiveSlot:    0,
		PolicyMask:    0x06,
		EvalStride:    8,
		ConfThreshold: 80,
		AuthK0:        k0New,
		AuthK1:        k1New,
		PrevAuthK0:    k0Old,
		PrevAuthK1:    k1Old,
	}
	if err := objs.V2CtrlMap.Update(&z, &ctrl, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	const (
		xdpDrop = 1
		xdpTx   = 3
	)
	sm := [6]byte{0x02, 0, 0, 0, 0, 1}
	dm := [6]byte{0x02, 0, 0, 0, 0, 2}
	sip := net.IPv4(10, 99, 4, 1)
	dip := net.IPv4(10, 99, 4, 2)
	// 1. Frame signed with previous grace key MUST be accepted and replied with NEW key MAC
	oldReq := wire.NewV2PolicySet(1, 0, k0Old, k1Old, 1, 0x04, true, 4, 90, 0)
	ret, out, err := objs.XdpV2Entry.Test(buildEthIPv4UDPPacket(sm, dm, sip, dip, 45000, wire.V2DefaultPort, oldReq.MarshalBinary()))
	if err != nil || ret != xdpTx {
		t.Fatalf("grace-key OP_POLICY_SET failed: ret=%d err=%v", ret, err)
	}
	repOld, err := wire.UnmarshalV2(out[42:])
	if err != nil || !wire.VerifyV2ReplyMAC32(k0New, k1New, repOld) {
		t.Fatalf("expected grace-key reply to carry NEW key MAC: err=%v", err)
	}
	// 2. Frame signed with new active key MUST be accepted
	newReq := wire.NewV2PolicySet(2, 0, k0New, k1New, 2, 0x02, false, 8, 80, 0)
	ret, out, err = objs.XdpV2Entry.Test(buildEthIPv4UDPPacket(sm, dm, sip, dip, 45000, wire.V2DefaultPort, newReq.MarshalBinary()))
	if err != nil || ret != xdpTx {
		t.Fatalf("new-key OP_POLICY_SET failed: ret=%d err=%v", ret, err)
	}
	repNew, err := wire.UnmarshalV2(out[42:])
	if err != nil || !wire.VerifyV2ReplyMAC32(k0New, k1New, repNew) {
		t.Fatalf("expected new-key reply MAC verification to pass: err=%v", err)
	}
	// 3. Clear previous grace key -> old key MUST now be dropped
	if err := rotateAuthKeyMap(objs.V2CtrlMap, k0New, k1New, false); err != nil {
		t.Fatalf("rotateAuthKeyMap(keepPrev=false): %v", err)
	}
	oldReq2 := wire.NewV2PolicySet(3, 0, k0Old, k1Old, 3, 0x06, true, 4, 90, 0)
	ret, _, err = objs.XdpV2Entry.Test(buildEthIPv4UDPPacket(sm, dm, sip, dip, 45000, wire.V2DefaultPort, oldReq2.MarshalBinary()))
	if err != nil || ret != xdpDrop {
		t.Fatalf("expected old key to be dropped after grace clear: ret=%d err=%v", ret, err)
	}
}

func TestXDPV2IPv6SwarmForwardHop1AndHop2(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF for BPF_PROG_TEST_RUN")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	z := uint32(0)
	luts := nn.DefaultV2LUTs()
	bluts := v2LutsToBPF(luts)
	if err := objs.V2LutMap.Update(&z, &bluts, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for idx, prog := range map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	} {
		fd := uint32(prog.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	var fw nn.FloatV2Weights
	for c := 0; c < 4; c++ {
		for k := 0; k < 8; k++ {
			fw.W1[c*4][c*8+k] = 0.8
		}
		fw.W2[c*2][c*4] = 0.9
		fw.W3[c][c*2] = 1.6
	}
	qRep, err := nn.QuantizeV2(fw, nil)
	if err != nil {
		t.Fatal(err)
	}
	bm := v2ModelToBPF(qRep.Model)
	if err := objs.V2ModelMap.Update(&z, &bm, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	k0, k1 := uint64(0x1020304050607080), uint64(0x8877665544332211)
	ctrl := xdpv2V2ModelCtrl{
		ActiveSlot:    0,
		EvalStride:    8,
		ConfThreshold: 60,
		AuthK0:        k0,
		AuthK1:        k1,
	}
	if err := objs.V2CtrlMap.Update(&z, &ctrl, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	coordMAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	node1MAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	node2MAC := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x03}
	coordIP := net.ParseIP("fd00:5359:4e35::1")
	node1IP := net.ParseIP("fd00:5359:4e35::2")
	node2IP := net.ParseIP("fd00:5359:4e35::3")

	var pbe [2]byte
	binary.BigEndian.PutUint16(pbe[:], wire.V2DefaultPort)
	route := xdpv2V2PeerRoute{
		Active:  1,
		DstPort: binary.NativeEndian.Uint16(pbe[:]),
		UseFib:  0, // static MAC path so BPF_PROG_TEST_RUN returns XDP_TX directly
		IsIpv6:  1,
		DstMac:  node2MAC,
		SrcMac:  node1MAC,
	}
	copy(route.DstIp6[:], node2IP.To16())
	if err := objs.V2PeerMap.Update(&z, &route, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	var x [wire.V2InDim]int8
	for k := 0; k < 8; k++ {
		x[16+k] = 100
	}
	fwdReq := wire.NewV2SwarmForward(10, 0, k0, k1, 1, 0, 0, x)
	hop1In := buildEthIPv6UDPPacket(coordMAC, node1MAC, coordIP, node1IP, 45123, wire.V2DefaultPort, fwdReq.MarshalBinary())
	const (
		xdpDrop = 1
		xdpTx   = 3
	)
	ret, hop1Out, err := objs.XdpV2Entry.Test(hop1In)
	if err != nil || ret != xdpTx {
		t.Fatalf("IPv6 Hop-1 OP_SWARM_FORWARD failed: ret=%d err=%v", ret, err)
	}
	if !verifyIPv6UDPChecksum(hop1Out) {
		t.Fatal("IPv6 Hop-1 forwarded packet has invalid RFC 8200 UDP checksum")
	}
	if !net.IP(hop1Out[22:38]).Equal(node1IP) || !net.IP(hop1Out[38:54]).Equal(node2IP) {
		t.Fatalf("IPv6 Hop-1 L3 rewrite mismatch: src=%s dst=%s", net.IP(hop1Out[22:38]), net.IP(hop1Out[38:54]))
	}
	hop1Frame, err := wire.UnmarshalV2(hop1Out[62:])
	if err != nil {
		t.Fatal(err)
	}
	if hop1Frame.Opcode != wire.V2OpInfer || hop1Frame.Body[70] != 0xAA || hop1Frame.Body[83] != 0x56 {
		t.Fatalf("unexpected IPv6 Hop-1 markers: op=0x%x m70=0x%x m83=0x%x", hop1Frame.Opcode, hop1Frame.Body[70], hop1Frame.Body[83])
	}
	if !net.IP(hop1Frame.Body[92:108]).Equal(coordIP) {
		t.Fatalf("IPv6 Hop-1 coordinator IP mismatch: got %s want %s", net.IP(hop1Frame.Body[92:108]), coordIP)
	}

	// Tampering body[92] (the embedded IPv6 coordinator return address) MUST fail Hop-2 MAC auth!
	tampered := append([]byte(nil), hop1Out...)
	tampered[62+16+92] ^= 0xFF
	stBefore, _ := readV2Stats(objs.V2StatsMap)
	ret, _, err = objs.XdpV2Entry.Test(tampered)
	if err != nil || ret != xdpDrop {
		t.Fatalf("expected tampered IPv6 Hop-2 coord_ip6 to be dropped: ret=%d err=%v", ret, err)
	}
	stAfter, _ := readV2Stats(objs.V2StatsMap)
	if stAfter.AuthFail <= stBefore.AuthFail {
		t.Fatalf("expected AuthFail increment on tampered IPv6 Hop-2 MAC")
	}

	// Authentic Hop-1 output fed to Hop-2 verifies MAC cleanly (cold FIB in TEST_RUN emits to v2_fwd_rb -> FIBFallback++)
	stBefore2, _ := readV2Stats(objs.V2StatsMap)
	ret, _, err = objs.XdpV2Entry.Test(hop1Out)
	if err != nil {
		t.Fatalf("IPv6 Hop-2 test run failed: %v", err)
	}
	stAfter2, _ := readV2Stats(objs.V2StatsMap)
	if stAfter2.AuthFail != stBefore2.AuthFail {
		t.Fatalf("authentic IPv6 Hop-2 frame triggered AuthFail")
	}
	if ret == xdpDrop && stAfter2.FIBFallback <= stBefore2.FIBFallback {
		t.Fatalf("IPv6 Hop-2 dropped without emitting cold-neighbor fallback: ret=%d before=%+v after=%+v", ret, stBefore2, stAfter2)
	}
}

func TestXDPV2LPMAllowlistIPv4AndIPv6(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF for BPF_PROG_TEST_RUN")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	z := uint32(0)
	bluts := v2LutsToBPF(nn.DefaultV2LUTs())
	if err := objs.V2LutMap.Update(&z, &bluts, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for idx, prog := range map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	} {
		fd := uint32(prog.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	// Policy drops EVERY predicted class with conf >= 0 on stride=2 so allowlist bypass is decisive.
	ctrl := xdpv2V2ModelCtrl{
		ActiveSlot:    0,
		PolicyMask:    0xFF,
		InlineEnforce: 1,
		EvalStride:    2,
		ConfThreshold: 0,
		InlineModelId: 0,
	}
	if err := objs.V2CtrlMap.Update(&z, &ctrl, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	if _, err := lpmUpdateCIDR(objs.V2Allow4Map, objs.V2Allow6Map, "10.99.50.0/24", false); err != nil {
		t.Fatal(err)
	}
	if _, err := lpmUpdateCIDR(objs.V2Allow4Map, objs.V2Allow6Map, "fd00:5359:4e35:50::/64", false); err != nil {
		t.Fatal(err)
	}
	cidrs, err := lpmListCIDRs(objs.V2Allow4Map, objs.V2Allow6Map)
	if err != nil || len(cidrs) != 2 {
		t.Fatalf("lpmListCIDRs: got=%v err=%v", cidrs, err)
	}

	sm := [6]byte{0x02, 0, 0, 0, 0, 1}
	dm := [6]byte{0x02, 0, 0, 0, 0, 2}
	const (
		xdpDrop = 1
		xdpPass = 2
	)
	// Allowlisted IPv4 + IPv6 flows MUST always XDP_PASS across stride boundaries.
	for i := 0; i < 4; i++ {
		p4 := buildEthIPv4UDPPacket(sm, dm, net.IPv4(10, 99, 50, 7), net.IPv4(10, 99, 50, 2), 40000, uint16(8000+i), make([]byte, 32))
		if ret, _, err := objs.XdpV2Entry.Test(p4); err != nil || ret != xdpPass {
			t.Fatalf("allowlisted IPv4 pkt %d dropped: ret=%d err=%v", i, ret, err)
		}
		p6 := buildEthIPv6UDPPacket(sm, dm, net.ParseIP("fd00:5359:4e35:50::7"), net.ParseIP("fd00:5359:4e35:50::2"), 40000, uint16(8000+i), make([]byte, 32))
		if ret, _, err := objs.XdpV2Entry.Test(p6); err != nil || ret != xdpPass {
			t.Fatalf("allowlisted IPv6 pkt %d dropped: ret=%d err=%v", i, ret, err)
		}
	}
	st, err := readV2Stats(objs.V2StatsMap)
	if err != nil {
		t.Fatal(err)
	}
	if st.AllowlistPass != 8 || st.InlineDrop != 0 {
		t.Fatalf("unexpected allowlist stats: allowlist_pass=%d inline_drop=%d", st.AllowlistPass, st.InlineDrop)
	}

	// Non-allowlisted IPv4 + IPv6 flows MUST drop on packet #2 (stride=2).
	for i := 0; i < 2; i++ {
		p4 := buildEthIPv4UDPPacket(sm, dm, net.IPv4(10, 99, 51, 7), net.IPv4(10, 99, 51, 2), 40000, uint16(9000+i), make([]byte, 32))
		ret, _, err := objs.XdpV2Entry.Test(p4)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 && ret != xdpDrop {
			t.Fatalf("non-allowlisted IPv4 pkt #2 expected XDP_DROP, got %d", ret)
		}
		p6 := buildEthIPv6UDPPacket(sm, dm, net.ParseIP("fd00:5359:4e35:51::7"), net.ParseIP("fd00:5359:4e35:51::2"), 40000, uint16(9000+i), make([]byte, 32))
		ret6, _, err := objs.XdpV2Entry.Test(p6)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 && ret6 != xdpDrop {
			t.Fatalf("non-allowlisted IPv6 pkt #2 expected XDP_DROP, got %d", ret6)
		}
	}

	// Live rescue: adding 10.99.51.7/32 immediately overrides cached DROP verdict!
	if _, err := lpmUpdateCIDR(objs.V2Allow4Map, objs.V2Allow6Map, "10.99.51.7", false); err != nil {
		t.Fatal(err)
	}
	p4Rescue := buildEthIPv4UDPPacket(sm, dm, net.IPv4(10, 99, 51, 7), net.IPv4(10, 99, 51, 2), 40000, 9099, make([]byte, 32))
	if ret, _, err := objs.XdpV2Entry.Test(p4Rescue); err != nil || ret != xdpPass {
		t.Fatalf("live allowlist rescue failed: ret=%d err=%v", ret, err)
	}
}

func TestXDPV2CollisionFreeIPv6FlowKeyAndReset(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF for BPF_PROG_TEST_RUN")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	z := uint32(0)
	bluts := v2LutsToBPF(nn.DefaultV2LUTs())
	if err := objs.V2LutMap.Update(&z, &bluts, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for idx, prog := range map[uint32]*ebpf.Program{
		v2StageL1: objs.XdpV2Layer1,
		v2StageL2: objs.XdpV2Layer2,
		v2StageL3: objs.XdpV2Layer3,
	} {
		fd := uint32(prog.FD())
		if err := objs.V2Progs.Update(&idx, &fd, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	k0, k1 := uint64(0x2122232425262728), uint64(0x3132333435363738)
	ctrl := xdpv2V2ModelCtrl{ActiveSlot: 0, EvalStride: 8, ConfThreshold: 80, AuthK0: k0, AuthK1: k1}
	if err := objs.V2CtrlMap.Update(&z, &ctrl, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	sm := [6]byte{0x02, 0, 0, 0, 0, 1}
	dm := [6]byte{0x02, 0, 0, 0, 0, 2}
	// Two IPv6 addresses with IDENTICAL 32-bit XOR hash (0x0001^0x0001 == 0x0002^0x0002 == 0).
	ip6A := net.ParseIP("fd00:5359:0000:0001::1")
	ip6B := net.ParseIP("fd00:5359:0000:0002::2")
	dst6 := net.ParseIP("fd00:5359:4e35::99")
	const (
		xdpPass = 2
		xdpTx   = 3
	)
	for i := 0; i < 3; i++ {
		if ret, _, err := objs.XdpV2Entry.Test(buildEthIPv6UDPPacket(sm, dm, ip6A, dst6, 50000, uint16(8000+i), make([]byte, 48))); err != nil || ret != xdpPass {
			t.Fatalf("ip6A pkt %d failed: ret=%d err=%v", i, ret, err)
		}
	}
	for i := 0; i < 5; i++ {
		if ret, _, err := objs.XdpV2Entry.Test(buildEthIPv6UDPPacket(sm, dm, ip6B, dst6, 50000, uint16(9000+i), make([]byte, 48))); err != nil || ret != xdpPass {
			t.Fatalf("ip6B pkt %d failed: ret=%d err=%v", i, ret, err)
		}
	}

	queryFlow := func(seq uint32, target net.IP) uint64 {
		t.Helper()
		pkt := buildEthIPv6UDPPacket(sm, dm, dst6, dst6, 45000, wire.V2DefaultPort, wire.NewV2FlowInfer(seq, 0, target).MarshalBinary())
		ret, out, err := objs.XdpV2Entry.Test(pkt)
		if err != nil || ret != xdpTx || !verifyIPv6UDPChecksum(out) {
			t.Fatalf("OP_FLOW_INFER(%s) failed: ret=%d err=%v", target, ret, err)
		}
		resp, err := wire.UnmarshalV2(out[62:])
		if err != nil {
			t.Fatal(err)
		}
		return resp.DecodeFlowSummary().Packets
	}
	if pktsA := queryFlow(1, ip6A); pktsA != 3 {
		t.Fatalf("ip6A flow collision/mismatch: got pkts=%d want 3", pktsA)
	}
	if pktsB := queryFlow(2, ip6B); pktsB != 5 {
		t.Fatalf("ip6B flow collision/mismatch: got pkts=%d want 5", pktsB)
	}

	// Authenticated OP_FLOW_RESET over IPv6 targeting ip6A MUST delete only ip6A and leave ip6B intact.
	rst := wire.NewV2FlowReset(3, 0, k0, k1, 1, ip6A)
	ret, out, err := objs.XdpV2Entry.Test(buildEthIPv6UDPPacket(sm, dm, ip6B, dst6, 45000, wire.V2DefaultPort, rst.MarshalBinary()))
	if err != nil || ret != xdpTx || !verifyIPv6UDPChecksum(out) {
		t.Fatalf("IPv6 OP_FLOW_RESET failed: ret=%d err=%v", ret, err)
	}
	rstResp, err := wire.UnmarshalV2(out[62:])
	if err != nil || !wire.VerifyV2ReplyMAC32(k0, k1, rstResp) || rstResp.Body[0] != 1 {
		t.Fatalf("IPv6 OP_FLOW_RESET reply MAC/body invalid: err=%v body0=%d", err, rstResp.Body[0])
	}
	if pktsA := queryFlow(4, ip6A); pktsA != 0 {
		t.Fatalf("expected ip6A deleted after reset, got pkts=%d", pktsA)
	}
	if pktsB := queryFlow(5, ip6B); pktsB != 5 {
		t.Fatalf("expected ip6B intact after resetting ip6A, got pkts=%d", pktsB)
	}
}

func buildEthIPv4TCPPacket(srcMAC, dstMAC [6]byte, srcIP, dstIP net.IP, sport, dport uint16, flags byte, payload []byte) []byte {
	ipTot := 20 + 20 + len(payload)
	buf := make([]byte, 14+ipTot)
	copy(buf[0:6], dstMAC[:])
	copy(buf[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(buf[12:14], 0x0800)

	ip := buf[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTot))
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum16(ip))

	tcp := buf[34 : 54+len(payload)]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], payload)
	return buf
}

func TestXDPV2FlowTCPFlagsAndVerdictTTL(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF for BPF_PROG_TEST_RUN")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("RemoveMemlock: %v", err)
	}
	var objs xdpv2Objects
	if err := loadXdpv2Objects(&objs, nil); err != nil {
		t.Fatalf("loadXdpv2Objects: %v", err)
	}
	defer objs.Close()

	z := uint32(0)
	ctrl := xdpv2V2ModelCtrl{ActiveSlot: 0, InlineEnforce: 1, EvalStride: 32, ConfThreshold: 80}
	if err := objs.V2CtrlMap.Update(&z, &ctrl, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}

	sm := [6]byte{0x02, 0, 0, 0, 0, 1}
	dm := [6]byte{0x02, 0, 0, 0, 0, 2}
	sip := net.IPv4(10, 99, 42, 10)
	dip := net.IPv4(10, 99, 42, 20)
	const (
		xdpDrop = 1
		xdpPass = 2
	)

	// Send 3 SYN-only (small <=80B), 1 PSH+ACK (200B payload), 1 RST, 1 FIN.
	pkts := [][]byte{
		buildEthIPv4TCPPacket(sm, dm, sip, dip, 40001, 80, 0x02, nil),
		buildEthIPv4TCPPacket(sm, dm, sip, dip, 40002, 443, 0x02, nil),
		buildEthIPv4TCPPacket(sm, dm, sip, dip, 40003, 8080, 0x02, nil),
		buildEthIPv4TCPPacket(sm, dm, sip, dip, 40004, 443, 0x18, make([]byte, 200)),
		buildEthIPv4TCPPacket(sm, dm, sip, dip, 40005, 443, 0x04, nil),
		buildEthIPv4TCPPacket(sm, dm, sip, dip, 40006, 443, 0x01, nil),
	}
	for i, p := range pkts {
		if ret, _, err := objs.XdpV2Entry.Test(p); err != nil || ret != xdpPass {
			t.Fatalf("tcp pkt %d failed: ret=%d err=%v", i, ret, err)
		}
	}

	var fkey xdpv2V2FlowKey
	fkey.Family = 2
	copy(fkey.Addr[:4], sip.To4())
	var fs xdpv2V2FlowState
	if err := objs.V2FlowMap.Lookup(&fkey, &fs); err != nil {
		t.Fatalf("V2FlowMap lookup: %v", err)
	}
	if fs.TcpCount != 6 || fs.SynCount != 3 || fs.PshCount != 1 || fs.RstCount != 1 || fs.FinCount != 1 || fs.SmallPktCount != 5 || fs.WindowPkts != 6 {
		t.Fatalf("unexpected TCP flag/small counters in kernel v2_flow_state: %+v", fs)
	}

	// Verify 60s verdict TTL: stamp an expired VerdictTsNs (1ns) with Verdict=DROP -> must auto-clear and XDP_PASS!
	fs.Verdict = 1
	fs.VerdictTsNs = 1
	if err := objs.V2FlowMap.Update(&fkey, &fs, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	ret, _, err := objs.XdpV2Entry.Test(buildEthIPv4TCPPacket(sm, dm, sip, dip, 40007, 443, 0x10, nil))
	if err != nil || ret != xdpPass {
		t.Fatalf("expected expired DROP verdict TTL to auto-clear and XDP_PASS, got ret=%d err=%v", ret, err)
	}
	if err := objs.V2FlowMap.Lookup(&fkey, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Verdict != 0 || fs.VerdictTsNs != 0 {
		t.Fatalf("expected verdict cleared after TTL expiry, got verdict=%d ts=%d", fs.Verdict, fs.VerdictTsNs)
	}

	// Verify non-expired VerdictTsNs (far future) stays XDP_DROP.
	fs.Verdict = 1
	fs.VerdictTsNs = ^uint64(0) - 100_000_000_000
	if err := objs.V2FlowMap.Update(&fkey, &fs, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	ret, _, err = objs.XdpV2Entry.Test(buildEthIPv4TCPPacket(sm, dm, sip, dip, 40008, 443, 0x10, nil))
	if err != nil || ret != xdpDrop {
		t.Fatalf("expected active DROP verdict within TTL to XDP_DROP, got ret=%d err=%v", ret, err)
	}
}
