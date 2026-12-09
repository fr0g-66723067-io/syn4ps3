package bench

import (
	"context"
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/server"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestBenchRunContextAndValidation(t *testing.T) {
	var m nn.Model
	m.W1[0][0] = 2
	m.W2[0][0] = 3
	m.Shift1 = 1
	m.Shift2 = 1

	srv, err := server.ListenUDP("127.0.0.1:0", m)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() { _ = srv.Serve(srvCtx) }()

	// Invalid configs must fail cleanly.
	if _, err := Run(Config{Addr: srv.Addr(), Count: 0}); err == nil {
		t.Fatalf("expected error for Count=0")
	}
	if _, err := Run(Config{Addr: srv.Addr(), Count: 10, Workers: MaxWorkers + 1}); err == nil {
		t.Fatalf("expected error for Workers > MaxWorkers")
	}

	res, err := RunContext(context.Background(), Config{
		Addr:       srv.Addr(),
		Count:      40,
		Warmup:     4,
		Workers:    2,
		Timeout:    250 * time.Millisecond,
		MaxRetries: 2,
		Input:      [wire.PayloadLen]int8{10, 20, 30},
		RefModel:   &m,
	})
	if err != nil {
		t.Fatalf("RunContext: %v", err)
	}
	if res.Count != 40 || res.Workers != 2 || res.PPS <= 0 || res.Max < res.Min {
		t.Fatalf("unexpected bench result: %+v", res)
	}

	// Pre-cancelled context must exit quickly with an error.
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if _, err := RunContext(cCtx, Config{
		Addr:    srv.Addr(),
		Count:   10,
		Workers: 1,
		Timeout: 100 * time.Millisecond,
	}); err == nil {
		t.Fatalf("expected error on cancelled context")
	}
}
