package syn4ps3_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

func makeBYOCSV(dim, classes, perClass int, seed int64) []byte {
	rng := rand.New(rand.NewSource(seed))
	var buf bytes.Buffer
	block := dim / classes
	for c := 0; c < classes; c++ {
		for n := 0; n < perClass; n++ {
			for i := 0; i < dim; i++ {
				v := -100.0 + rng.NormFloat64()*15.0
				if i >= c*block && i < (c+1)*block {
					v = 300.0 + rng.NormFloat64()*15.0
				}
				fmt.Fprintf(&buf, "%.2f,", v)
			}
			fmt.Fprintf(&buf, "%d\n", c)
		}
	}
	return buf.Bytes()
}

func TestPublicSDKV1EndToEndBYODataset(t *testing.T) {
	raw := makeBYOCSV(syn4ps3.V1InDim, syn4ps3.V1OutDim, 12, 7)
	samples, sc, err := syn4ps3.ParseV1Dataset(raw, "byo.csv", syn4ps3.DatasetOptions{})
	if err != nil {
		t.Fatalf("ParseV1Dataset: %v", err)
	}
	tr, te, err := syn4ps3.SplitV1Dataset(samples, 0.75, 7)
	if err != nil {
		t.Fatalf("SplitV1Dataset: %v", err)
	}
	rep, err := syn4ps3.TrainV1OnDataset(7, 80, tr, te)
	if err != nil {
		t.Fatalf("TrainV1OnDataset: %v", err)
	}
	if rep.QuantAccuracy < 0.90 {
		t.Fatalf("low v1 accuracy: %.2f%%", rep.QuantAccuracy*100)
	}

	srv, err := syn4ps3.ListenV1UDP("127.0.0.1:0", rep.Model)
	if err != nil {
		t.Fatalf("ListenV1UDP: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	cl, err := syn4ps3.DialV1(srv.Addr(), 250*time.Millisecond, 2, 1)
	if err != nil {
		t.Fatalf("DialV1: %v", err)
	}
	defer cl.Close()

	// Transform a brand-new float vector using the fitted Scaler and assert bit-exact parity.
	rawVec := make([]float64, syn4ps3.V1InDim)
	for i := 0; i < 4; i++ {
		rawVec[i] = 300.0
	}
	qVec, err := sc.TransformV1(rawVec)
	if err != nil {
		t.Fatalf("TransformV1: %v", err)
	}
	reply, err := cl.SendContext(ctx, qVec)
	if err != nil {
		t.Fatalf("SendContext: %v", err)
	}
	want := rep.Model.Forward(qVec)
	if reply.Output != want || syn4ps3.ArgmaxV1(reply.Output) != 0 {
		t.Fatalf("v1 parity mismatch: got=%v want=%v", reply.Output, want)
	}
}

func TestPublicSDKV2ClientHelpersAndCrypto(t *testing.T) {
	// Build a quantized v2 model from external float weights via pkg/syn4ps3.
	var fw syn4ps3.FloatV2Weights
	for c := 0; c < syn4ps3.V2OutDim; c++ {
		for k := 0; k < 8; k++ {
			fw.W1[c*4][c*8+k] = 0.8
		}
		fw.W2[c*2][c*4] = 0.9
		fw.W3[c][c*2] = 1.5
	}
	qRep, err := syn4ps3.QuantizeV2(fw, nil)
	if err != nil {
		t.Fatalf("QuantizeV2: %v", err)
	}
	model := qRep.Model
	luts := syn4ps3.DefaultV2LUTs()

	// Spin up an in-process mock v2 UDP server implementing OP_INFER, OP_BATCH_INFER, OP_PING, OP_STATS.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			f, err := syn4ps3.UnmarshalV2Frame(buf[:n])
			if err != nil {
				continue
			}
			rep := f
			rep.Ack = f.Seq
			rep.Opcode = f.Opcode | syn4ps3.V2OpRespBit
			rep.Body = [256]byte{}
			switch f.Opcode {
			case syn4ps3.V2OpPing:
				binary.BigEndian.PutUint64(rep.Body[0:8], 123456)
				rep.Body[8] = 1
				rep.Body[9] = syn4ps3.V2MaxModels
				rep.Body[10] = 1
				rep.Body[11] = 8
				rep.Body[12] = 75
			case syn4ps3.V2OpStats:
				binary.BigEndian.PutUint64(rep.Body[0:8], 42)
			case syn4ps3.V2OpInfer, syn4ps3.V2OpBatchInfer:
				cnt := int(f.BatchLen)
				if f.Opcode == syn4ps3.V2OpInfer || cnt < 1 {
					cnt = 1
				}
				rep.BatchLen = uint8(cnt)
				for b := 0; b < cnt; b++ {
					var in [syn4ps3.V2InDim]int8
					for i := 0; i < syn4ps3.V2InDim; i++ {
						in[i] = int8(f.Body[b*64+i])
					}
					logits, pred, conf := model.Forward(in, luts)
					off := b * 16
					for o := 0; o < 8; o++ {
						rep.Body[off+o] = byte(logits[o])
					}
					rep.Body[off+8] = pred
					rep.Body[off+9] = conf
					rep.Body[off+11] = f.ModelID
				}
			}
			_, _ = pc.WriteToUDP(rep.MarshalBinary(), addr)
		}
	}()

	cl, err := syn4ps3.DialV2(pc.LocalAddr().String(), 250*time.Millisecond, 1, 1)
	if err != nil {
		t.Fatalf("DialV2: %v", err)
	}
	defer cl.Close()

	ctx := context.Background()
	ping, err := syn4ps3.PingV2(ctx, cl, 0)
	if err != nil || ping.KTimeNS != 123456 || ping.ActiveSlot != 1 || !ping.InlineEnforce || ping.ConfThreshold != 75 {
		t.Fatalf("PingV2 mismatch: %+v err=%v", ping, err)
	}
	st, _, err := syn4ps3.StatsV2(ctx, cl, 0)
	if err != nil || st.RxValid != 42 {
		t.Fatalf("StatsV2 mismatch: %+v err=%v", st, err)
	}

	var in0 [syn4ps3.V2InDim]int8
	for i := 0; i < 8; i++ {
		in0[i] = 100
	}
	item, _, err := syn4ps3.InferV2(ctx, cl, 0, in0)
	if err != nil {
		t.Fatalf("InferV2: %v", err)
	}
	wantLogits, wantPred, wantConf := model.Forward(in0, luts)
	if item.Logits != wantLogits || item.PredClass != wantPred || item.Confidence != wantConf {
		t.Fatalf("InferV2 mismatch: got=(%v,%d,%d) want=(%v,%d,%d)", item.Logits, item.PredClass, item.Confidence, wantLogits, wantPred, wantConf)
	}

	batchItems, _, err := syn4ps3.BatchInferV2(ctx, cl, 0, [][syn4ps3.V2InDim]int8{in0, in0})
	if err != nil || len(batchItems) != 2 || batchItems[1].Logits != wantLogits {
		t.Fatalf("BatchInferV2 mismatch: items=%+v err=%v", batchItems, err)
	}

	// Key generation, file loading, operand TLV, and Coordinator construction.
	hexKey, k0, k1, err := syn4ps3.GenerateKey128()
	if err != nil || len(hexKey) != 32 {
		t.Fatalf("GenerateKey128: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "swarm.key")
	if err := os.WriteFile(keyPath, []byte(hexKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lk0, lk1, err := syn4ps3.LoadKeyFile(keyPath)
	if err != nil || lk0 != k0 || lk1 != k1 {
		t.Fatalf("LoadKeyFile mismatch: err=%v", err)
	}
	op, err := syn4ps3.EncodeBinaryOperand([]byte("k"), []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	dk, dv, err := syn4ps3.DecodeBinaryOperand(op)
	if err != nil || string(dk) != "k" || string(dv) != "v" {
		t.Fatalf("DecodeBinaryOperand mismatch")
	}
	coord, err := syn4ps3.NewCoordinator([]syn4ps3.NodeEndpoint{{Name: "n1", Addr: "127.0.0.1:9998"}}, k0, k1, 50*time.Millisecond, 0)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	_ = coord.Close()
}

func TestPublicSDKV2UserspaceServerAndControlHelpers(t *testing.T) {
	_, k0, k1, err := syn4ps3.GenerateKey128()
	if err != nil {
		t.Fatalf("GenerateKey128: %v", err)
	}
	var fw syn4ps3.FloatV2Weights
	for c := 0; c < syn4ps3.V2OutDim; c++ {
		for k := 0; k < 8; k++ {
			fw.W1[c*4][c*8+k] = 0.8
		}
		fw.W2[c*2][c*4] = 0.9
		fw.W3[c][c*2] = 1.6
	}
	qRep, err := syn4ps3.QuantizeV2(fw, nil)
	if err != nil {
		t.Fatalf("QuantizeV2: %v", err)
	}

	srv, err := syn4ps3.ListenV2UDP("127.0.0.1:0", syn4ps3.V2UDPConfig{
		Models:        map[uint8]syn4ps3.V2Model{0: qRep.Model},
		AuthK0:        k0,
		AuthK1:        k1,
		PolicyMask:    1 << 1, // drop class 1
		EvalStride:    8,
		ConfThreshold: 80,
	})
	if err != nil {
		t.Fatalf("ListenV2UDP: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	cl, err := syn4ps3.DialV2(srv.Addr(), 150*time.Millisecond, 1, 1)
	if err != nil {
		t.Fatalf("DialV2: %v", err)
	}
	defer cl.Close()

	var x0, x1 [syn4ps3.V2InDim]int8
	for i := range x0 {
		x0[i], x1[i] = -10, -10
	}
	for k := 0; k < 8; k++ {
		x0[k] = 100
		x1[8+k] = 100
	}

	// PolicyEnforceV2 allows class 0 and drops class 1
	item, _, err := syn4ps3.PolicyEnforceV2(ctx, cl, 0, x0)
	if err != nil || item.PredClass != 0 {
		t.Fatalf("PolicyEnforceV2(class 0): item=%+v err=%v", item, err)
	}
	fastCl, err := syn4ps3.DialV2(srv.Addr(), 40*time.Millisecond, 0, 50)
	if err != nil {
		t.Fatalf("DialV2 fastCl: %v", err)
	}
	defer fastCl.Close()
	if _, _, err := syn4ps3.PolicyEnforceV2(ctx, fastCl, 0, x1); err == nil {
		t.Fatal("expected PolicyEnforceV2 drop on class 1")
	}

	// PolicySetV2 (verifies reply MAC)
	polRes, err := syn4ps3.PolicySetV2(ctx, cl, 0, k0, k1, 1, 1<<2, true, 4, 96, 0)
	if err != nil || !polRes.InlineEnforce || polRes.EvalStride != 4 || polRes.ConfThreshold != 96 {
		t.Fatalf("PolicySetV2: res=%+v err=%v", polRes, err)
	}

	// WeightDeltaV2 flips active slot and verifies reply MAC
	var dw3 [syn4ps3.V2H2Dim]int8
	wdRes, err := syn4ps3.WeightDeltaV2(ctx, cl, 0, k0, k1, 2, 7, dw3, 500000)
	if err != nil || wdRes.NewSlot != 1 || wdRes.Neuron != 7 {
		t.Fatalf("WeightDeltaV2: res=%+v err=%v", wdRes, err)
	}
	after, _, err := syn4ps3.InferV2(ctx, cl, 0, x0)
	if err != nil || after.ActiveSlot != 1 || after.PredClass != 7 {
		t.Fatalf("post-WeightDeltaV2 infer: item=%+v err=%v", after, err)
	}

	// FlowResetV2 verifies reply MAC
	if _, err := syn4ps3.FlowResetV2(ctx, cl, 0, k0, k1, 3, net.IPv4(10, 0, 0, 1)); err != nil {
		t.Fatalf("FlowResetV2: %v", err)
	}
}

func TestPublicSDKSysModelSigningAndVerification(t *testing.T) {
	if syn4ps3.BlobKindSysModel != 2 {
		t.Fatalf("BlobKindSysModel = %d, want 2", syn4ps3.BlobKindSysModel)
	}
	if syn4ps3.V2ModelRawSize != 2928 {
		t.Fatalf("V2ModelRawSize = %d, want 2928", syn4ps3.V2ModelRawSize)
	}

	// Build a deterministic valid V2Model.
	var fw syn4ps3.FloatV2Weights
	for c := range syn4ps3.V2OutDim {
		fw.W1[c*4][c*8] = 1.0
		fw.W2[c*2][c*4] = 1.0
		fw.W3[c][c*2] = 1.5
	}
	qRep, err := syn4ps3.QuantizeV2(fw, nil)
	if err != nil {
		t.Fatalf("QuantizeV2: %v", err)
	}
	model := qRep.Model

	// Binary 2,928-byte raw round-trip.
	raw, err := syn4ps3.EncodeV2ModelRaw(model)
	if err != nil {
		t.Fatalf("EncodeV2ModelRaw: %v", err)
	}
	if len(raw) != syn4ps3.V2ModelRawSize {
		t.Fatalf("raw len = %d, want %d", len(raw), syn4ps3.V2ModelRawSize)
	}
	decoded, err := syn4ps3.DecodeV2ModelRaw(raw)
	if err != nil {
		t.Fatalf("DecodeV2ModelRaw: %v", err)
	}
	if decoded != model {
		t.Fatal("DecodeV2ModelRaw round-trip mismatch")
	}

	// Keypair file generation and hex/file loading.
	dir := t.TempDir()
	privPath := filepath.Join(dir, "model.key")
	pubPath := filepath.Join(dir, "model.pub")
	pub, err := syn4ps3.WriteEd25519KeypairFiles(privPath, pubPath)
	if err != nil {
		t.Fatalf("WriteEd25519KeypairFiles: %v", err)
	}
	priv, err := syn4ps3.LoadEd25519PrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadEd25519PrivateKey(file): %v", err)
	}
	pubLoaded, err := syn4ps3.LoadEd25519PublicKey(pubPath)
	if err != nil || !bytes.Equal(pubLoaded, pub) {
		t.Fatalf("LoadEd25519PublicKey(file): err=%v", err)
	}
	pubFromHex, err := syn4ps3.ParseEd25519PublicKeyHex(hex.EncodeToString(pub))
	if err != nil || !bytes.Equal(pubFromHex, pub) {
		t.Fatalf("ParseEd25519PublicKeyHex: err=%v", err)
	}
	privFromHex, err := syn4ps3.ParseEd25519PrivateKeyHex(hex.EncodeToString(priv))
	if err != nil || !bytes.Equal(privFromHex, priv) {
		t.Fatalf("ParseEd25519PrivateKeyHex: err=%v", err)
	}

	// Sign & verify v2 SYNS envelope with monotonic epoch.
	envV2, err := syn4ps3.SignSysModelWithEpoch(model, priv, 7)
	if err != nil {
		t.Fatalf("SignSysModelWithEpoch: %v", err)
	}
	if !syn4ps3.IsSignedSysModelEnvelope(envV2) {
		t.Fatal("IsSignedSysModelEnvelope(envV2) = false")
	}
	if len(envV2) != syn4ps3.SysModelSignedV2HeaderBytes+syn4ps3.V2ModelRawSize {
		t.Fatalf("envV2 len = %d", len(envV2))
	}
	gotModel, gotEpoch, gotSHA, err := syn4ps3.VerifySysModelWithEpoch(envV2, pub, 7)
	if err != nil {
		t.Fatalf("VerifySysModelWithEpoch(minEpoch=7): %v", err)
	}
	if gotModel != model || gotEpoch != 7 || gotSHA != syn4ps3.SHA256Hex(raw) {
		t.Fatalf("VerifySysModelWithEpoch mismatch: epoch=%d sha=%s", gotEpoch, gotSHA)
	}

	// Anti-rollback floor rejects lower epoch with sentinel error.
	if _, _, _, err := syn4ps3.VerifySysModelWithEpoch(envV2, pub, 8); !errors.Is(err, syn4ps3.ErrSysModelEpochRollback) {
		t.Fatalf("expected ErrSysModelEpochRollback, got %v", err)
	}

	// Tampered epoch or payload fails Ed25519 verification.
	tampered := append([]byte(nil), envV2...)
	tampered[8] ^= 0x01
	if _, _, _, err := syn4ps3.VerifySysModelWithEpoch(tampered, pub, 0); err == nil {
		t.Fatal("expected error for tampered epoch byte")
	}
	tamperedPayload := append([]byte(nil), envV2...)
	tamperedPayload[len(tamperedPayload)-1] ^= 0x01
	if _, _, _, err := syn4ps3.VerifySysModelWithEpoch(tamperedPayload, pub, 0); err == nil {
		t.Fatal("expected error for tampered payload byte")
	}

	// Wrong public key fails verification.
	otherPub, _, err := syn4ps3.GenerateSysModelKeypair()
	if err != nil {
		t.Fatalf("GenerateSysModelKeypair: %v", err)
	}
	if _, err := syn4ps3.VerifySysModel(envV2, otherPub); err == nil {
		t.Fatal("expected error with wrong public key")
	}

	// Unsigned raw bytes fail closed with ErrSysModelNotEnvelope.
	if _, err := syn4ps3.VerifySysModel(raw, pub); !errors.Is(err, syn4ps3.ErrSysModelNotEnvelope) {
		t.Fatalf("expected ErrSysModelNotEnvelope for unsigned raw bytes, got %v", err)
	}

	// v1 envelope verifies at minEpoch=0 and fails rollback at minEpoch=1.
	envV1, err := syn4ps3.SignSysModel(model, priv)
	if err != nil {
		t.Fatalf("SignSysModel: %v", err)
	}
	m1, err := syn4ps3.VerifySysModel(envV1, pub)
	if err != nil || m1 != model {
		t.Fatalf("VerifySysModel(v1): err=%v", err)
	}
	if _, _, _, err := syn4ps3.VerifySysModelWithEpoch(envV1, pub, 1); !errors.Is(err, syn4ps3.ErrSysModelEpochRollback) {
		t.Fatalf("expected ErrSysModelEpochRollback for v1 under minEpoch=1, got %v", err)
	}

	// UnwrapSysModelPayloadWithEpoch fail-closed vs unsigned dev mode.
	unwrapped, signed, ep, sha, err := syn4ps3.UnwrapSysModelPayloadWithEpoch(envV2, pub, 7)
	if err != nil || !signed || ep != 7 || sha != gotSHA || !bytes.Equal(unwrapped, raw) {
		t.Fatalf("UnwrapSysModelPayloadWithEpoch(signed): signed=%v ep=%d err=%v", signed, ep, err)
	}
	devUnwrapped, devSigned, devEpoch, _, err := syn4ps3.UnwrapSysModelPayloadWithEpoch(raw, nil, 0)
	if err != nil || devSigned || devEpoch != 0 || !bytes.Equal(devUnwrapped, raw) {
		t.Fatalf("UnwrapSysModelPayloadWithEpoch(dev): signed=%v ep=%d err=%v", devSigned, devEpoch, err)
	}
}

func TestPublicSDKAIAttackerDefense(t *testing.T) {
	if lbl, err := syn4ps3.ParseAIAttackerLabel("ai_attacker"); err != nil || lbl != syn4ps3.AIAttackerClassAttacker {
		t.Fatalf("ParseAIAttackerLabel(ai_attacker) = (%d, %v)", lbl, err)
	}
	if name := syn4ps3.V2ClassNameForType(syn4ps3.DatasetTypeAIAttacker, syn4ps3.AIAttackerClassAttacker); name != "ai_attacker" {
		t.Fatalf("V2ClassNameForType = %q", name)
	}
	rep, err := syn4ps3.TrainV2AIAttacker(syn4ps3.AIAttackerTrainOptions{
		Seed:   2026,
		Epochs: 60,
	})
	if err != nil {
		t.Fatalf("TrainV2AIAttacker: %v", err)
	}
	if rep.RecommendedPolicyMask != syn4ps3.AIAttackerPolicyMask || rep.AttackRecall < 0.90 || rep.BenignFalsePositive > 0.05 {
		t.Fatalf("unexpected ai_attacker SDK report: mask=0x%x recall=%.2f%% fp=%.2f%%",
			rep.RecommendedPolicyMask, rep.AttackRecall*100, rep.BenignFalsePositive*100)
	}
}
