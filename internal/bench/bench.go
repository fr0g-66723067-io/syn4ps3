package bench

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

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
	if cfg.Count <= 0 {
		return Result{}, fmt.Errorf("count must be > 0")
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 1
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
			rep, err := wc.Send(cfg.Input)
			if err != nil {
				wc.Close()
				return Result{}, fmt.Errorf("warmup req %d: %w", i+1, err)
			}
			if cfg.RefModel != nil && rep.Output != wantOut {
				wc.Close()
				return Result{}, fmt.Errorf("warmup mismatch: got %v want %v", rep.Output, wantOut)
			}
		}
		wc.Close()
	}

	type workerOut struct {
		rtts    []time.Duration
		retries int
		err     error
	}

	outs := make([]workerOut, cfg.Workers)
	perWorker := cfg.Count / cfg.Workers
	rem := cfg.Count % cfg.Workers

	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < cfg.Workers; w++ {
		n := perWorker
		if w < rem {
			n++
		}
		if n == 0 {
			continue
		}
		wg.Add(1)
		go func(idx, count int) {
			defer wg.Done()
			cl, err := client.Dial(cfg.Addr, cfg.Timeout, cfg.MaxRetries, 1)
			if err != nil {
				outs[idx].err = err
				return
			}
			defer cl.Close()

			rtts := make([]time.Duration, 0, count)
			retries := 0
			for i := 0; i < count; i++ {
				rep, err := cl.Send(cfg.Input)
				if err != nil {
					outs[idx].err = fmt.Errorf("worker %d req %d: %w", idx, i+1, err)
					return
				}
				if cfg.RefModel != nil && rep.Output != wantOut {
					outs[idx].err = fmt.Errorf("worker %d mismatch: got %v want %v", idx, rep.Output, wantOut)
					return
				}
				rtts = append(rtts, rep.RTT)
				retries += rep.Retries
			}
			outs[idx].rtts = rtts
			outs[idx].retries = retries
		}(w, n)
	}
	wg.Wait()
	elapsed := time.Since(start)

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
		Workers:    cfg.Workers,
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
