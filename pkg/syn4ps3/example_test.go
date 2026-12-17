package syn4ps3_test

import (
	"context"
	"fmt"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/pkg/syn4ps3"
)

func ExampleQuantizeV2() {
	var fw syn4ps3.FloatV2Weights
	for k := 0; k < 8; k++ {
		fw.W1[0][k] = 1.0
	}
	fw.W2[0][0] = 1.0
	fw.W3[0][0] = 2.0

	rep, err := syn4ps3.QuantizeV2(fw, nil)
	if err != nil {
		panic(err)
	}
	var in [syn4ps3.V2InDim]int8
	for k := 0; k < 8; k++ {
		in[k] = 120
	}
	_, pred, _ := rep.Model.Forward(in, syn4ps3.DefaultV2LUTs())
	fmt.Printf("pred=%d flags=0x%x\n", pred, rep.Model.Flags)
	// Output:
	// pred=0 flags=0x3
}

func ExampleListenV1UDP() {
	var m syn4ps3.V1Model
	m.W1[0][0] = 4
	m.W2[0][0] = 4
	m.Shift1 = 1
	m.Shift2 = 1

	srv, err := syn4ps3.ListenV1UDP("127.0.0.1:0", m)
	if err != nil {
		panic(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	cl, err := syn4ps3.DialV1(srv.Addr(), 250*time.Millisecond, 1, 1)
	if err != nil {
		panic(err)
	}
	defer cl.Close()

	var in [syn4ps3.V1PayloadLen]int8
	in[0] = 10
	rep, err := cl.SendContext(ctx, in)
	if err != nil {
		panic(err)
	}
	fmt.Printf("out=%v\n", rep.Output)
	// Output:
	// out=[40 0 0 0]
}

func ExampleSignSysModelWithEpoch() {
	var fw syn4ps3.FloatV2Weights
	fw.W1[0][0] = 1.0
	fw.W2[0][0] = 1.0
	fw.W3[0][0] = 1.5
	rep, err := syn4ps3.QuantizeV2(fw, nil)
	if err != nil {
		panic(err)
	}

	pub, priv, err := syn4ps3.GenerateSysModelKeypair()
	if err != nil {
		panic(err)
	}
	env, err := syn4ps3.SignSysModelWithEpoch(rep.Model, priv, 3)
	if err != nil {
		panic(err)
	}
	verified, epoch, _, err := syn4ps3.VerifySysModelWithEpoch(env, pub, 3)
	if err != nil {
		panic(err)
	}
	fmt.Printf("signed_bytes=%d epoch=%d match=%v\n", len(env), epoch, verified == rep.Model)
	// Output:
	// signed_bytes=3008 epoch=3 match=true
}
