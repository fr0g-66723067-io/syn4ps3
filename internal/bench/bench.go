package bench

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// MaxWorkers caps concurrent benchmark UDP sockets to prevent FD exhaustion.
const MaxWorkers = 256

// Config controls a latency/throughput benchmark run.
type Config struct {
	Addr       string
	Count      int
	Warmup     int
	Workers    int
	Timeout    time.Duration
	MaxRetries int
	Input      [wire.PayloadLen]int8
	RefModel   *nn.Model
}

// Result summarizes throughput and RTT percentiles.
type Result struct {
	Count      int           `json:"count"`
	Workers    int           `json:"workers"`
	TotalRetry int           `json:"total_retries"`
	Elapsed    time.Duration `json:"elapsed_ns"`
	PPS        float64       `json:"pps"`
	Min        time.Duration `json:"min_ns"`
	P50        time.Duration `json:"p50_ns"`
	P95        time.Duration `json:"p95_ns"`
	P99        time.Duration `json:"p99_ns"`
	Max        time.Duration `json:"max_ns"`
}

// Run executes warmup + timed requests across cfg.Workers concurrent UDP sockets.
func Run(cfg Config) (Result, error) {
	return RunContext(context.Background(), cfg)
}

// RunContext executes warmup + timed requests honoring ctx cancellation and cancelling peers on first error.
func RunContext(ctx context.Context, cfg Config) (Result, error) {
	if cfg.Count <= 0 {
		return Result{}, fmt.Errorf("count must be > 0")
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}
	if cfg.Workers > MaxWorkers {
		return Result{}, fmt.Errorf("workers %d exceeds max %d", cfg.Workers, MaxWorkers)
	}

	var wantOut [wire.OutputLen]int8
	if cfg.RefModel != nil {
		wantOut = cfg.RefModel.Forward(cfg.Input)
	}

	// Warmup on a single socket to populate ARP/caches.
	if cfg.Warmup > 0 {
		wc, err := client.Dial(cfg.Addr, cfg.Timeout, cfg.MaxRetries, 1)
		if err != nil {
			return Result{}, fmt.Errorf("warmup dial: %w", err)
		}
		for i := 0; i < cfg.Warmup; i++ {
			rep, err := wc.SendContext(ctx, cfg.Input)
			if err != nil {
				_ = wc.Close()
				return Result{}, fmt.Errorf("warmup req %d: %w", i+1, err)
			}
			if cfg.RefModel != nil && rep.Output != wantOut {
				_ = wc.Close()
				return Result{}, fmt.Errorf("warmup mismatch: got %v want %v", rep.Output, wantOut)
			}
		}
		if err := wc.Close(); err != nil {
			return Result{}, fmt.Errorf("warmup close: %w", err)
		}
	}

	// Pre-dial worker sockets so timing measures only wire inference, not socket setup.
	activeWorkers := cfg.Workers
	if activeWorkers > cfg.Count {
		activeWorkers = cfg.Count
	}
	clients := make([]*client.Client, activeWorkers)
	for w := 0; w < activeWorkers; w++ {
		cl, err := client.Dial(cfg.Addr, cfg.Timeout, cfg.MaxRetries, 1)
		if err != nil {
			for j := 0; j < w; j++ {
				_ = clients[j].Close()
			}
			return Result{}, fmt.Errorf("dial worker %d: %w", w, err)
		}
		clients[w] = cl
	}
	defer func() {
		for _, cl := range clients {
			_ = cl.Close()
		}
	}()

	type workerOut struct {
		rtts    []time.Duration
		retries int
		err     error
	}

	outs := make([]workerOut, activeWorkers)
	perWorker := cfg.Count / activeWorkers
	rem := cfg.Count % activeWorkers

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < activeWorkers; w++ {
		n := perWorker
		if w < rem {
			n++
		}
		wg.Add(1)
		go func(idx, count int, cl *client.Client) {
			defer wg.Done()
			rtts := make([]time.Duration, 0, count)
			retries := 0
			for i := 0; i < count; i++ {
				rep, err := cl.SendContext(runCtx, cfg.Input)
				if err != nil {
					outs[idx].err = fmt.Errorf("worker %d req %d: %w", idx, i+1, err)
					cancel()
					return
				}
				if cfg.RefModel != nil && rep.Output != wantOut {
					outs[idx].err = fmt.Errorf("worker %d mismatch: got %v want %v", idx, rep.Output, wantOut)
					cancel()
					return
				}
				rtts = append(rtts, rep.RTT)
				retries += rep.Retries
			}
			outs[idx].rtts = rtts
			outs[idx].retries = retries
		}(w, n, clients[w])
	}
	wg.Wait()
	elapsed := time.Since(start)
	if elapsed <= 0 {
		elapsed = time.Nanosecond
	}

	allRTTs := make([]time.Duration, 0, cfg.Count)
	totalRetries := 0
	for _, o := range outs {
		if o.err != nil {
			return Result{}, o.err
		}
		allRTTs = append(allRTTs, o.rtts...)
		totalRetries += o.retries
	}

	slices.Sort(allRTTs)
	pct := func(p float64) time.Duration {
		if len(allRTTs) == 0 {
			return 0
		}
		i := int(float64(len(allRTTs)-1) * p)
		return allRTTs[i]
	}

	return Result{
		Count:      len(allRTTs),
		Workers:    activeWorkers,
		TotalRetry: totalRetries,
		Elapsed:    elapsed,
		PPS:        float64(len(allRTTs)) / elapsed.Seconds(),
		Min:        allRTTs[0],
		P50:        pct(0.50),
		P95:        pct(0.95),
		P99:        pct(0.99),
		Max:        allRTTs[len(allRTTs)-1],
	}, nil
}
