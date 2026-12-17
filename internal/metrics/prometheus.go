package metrics

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
)

// Snapshot captures a point-in-time view of syn4ps3 v2 and plugin telemetry for Prometheus scraping.
type Snapshot struct {
	Node    string
	Mode    string
	V2      synbpf.V2Stats
	Plugins []synbpf.PluginSlotTelemetry
	Sys     *synbpf.SysStats
	// SysModelSHA256 is the active sys_model digest exposed as syn4ps3_sys_model_info.
	SysModelSHA256 string
	// SysCanaryRollbacks is the cumulative automatic sys_model canary rollback count.
	SysCanaryRollbacks uint64
	// SysSinkDelivered is the cumulative count of alerts delivered to the external sink.
	SysSinkDelivered uint64
	// SysSinkSpooled is the cumulative count of alerts spooled to the bounded disk queue.
	SysSinkSpooled uint64
	// SysSinkErrors is the cumulative count of alert sink delivery errors.
	SysSinkErrors uint64
	// SysAutopilotPromotions is the cumulative count of autopilot audit->LSM promotions.
	SysAutopilotPromotions uint64
	// SysAutopilotReversions is the cumulative count of autopilot LSM->audit reversions.
	SysAutopilotReversions uint64
	// SysK8sSyncErrors is the cumulative count of failed --k8s-auto pod sync attempts.
	SysK8sSyncErrors uint64
}

// Server serves Prometheus text exposition format (0.0.4) at /metrics and health at /healthz.
type Server struct {
	ln  net.Listener
	srv *http.Server

	mu                 sync.RWMutex
	sysModelSHA256     string
	sysCanaryRollbacks uint64
}

// Start binds an HTTP listener on addr (e.g. "127.0.0.1:9108") and serves /metrics until ctx is cancelled.
func Start(ctx context.Context, addr string, collect func() (Snapshot, error)) (*Server, error) {
	if collect == nil {
		return nil, fmt.Errorf("metrics collector cannot be nil")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen metrics %q: %w", addr, err)
	}
	s := &Server{ln: ln}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		snap, err := collect()
		if err != nil {
			http.Error(w, fmt.Sprintf("collect metrics: %v", err), http.StatusInternalServerError)
			return
		}
		s.mu.RLock()
		snap.SysModelSHA256 = s.sysModelSHA256
		snap.SysCanaryRollbacks = s.sysCanaryRollbacks
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		WritePrometheus(w, snap)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	s.srv = srv

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return s, nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// SetSysModelSHA256 updates the active sys_model SHA-256 digest exposed on /metrics.
func (s *Server) SetSysModelSHA256(hash string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.sysModelSHA256 = hash
	s.mu.Unlock()
}

// SetSysCanaryRollbacks sets the cumulative sys_model canary rollback counter.
func (s *Server) SetSysCanaryRollbacks(n uint64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.sysCanaryRollbacks = n
	s.mu.Unlock()
}

// IncSysCanaryRollback increments the sys_model canary rollback counter by one.
func (s *Server) IncSysCanaryRollback() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.sysCanaryRollbacks++
	s.mu.Unlock()
}

// Close stops the HTTP server immediately.
func (s *Server) Close() error {
	if s == nil || s.srv == nil {
		return nil
	}
	return s.srv.Close()
}

func escapeLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return v
}

// WritePrometheus encodes snap in Prometheus text exposition format (version 0.0.4).
func WritePrometheus(w io.Writer, snap Snapshot) {
	node := escapeLabel(snap.Node)
	mode := escapeLabel(snap.Mode)
	baseLabels := fmt.Sprintf(`node="%s",mode="%s"`, node, mode)

	writeCounter := func(name, help string, val uint64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s{%s} %d\n", name, help, name, name, baseLabels, val)
	}

	v := snap.V2
	writeCounter("syn4ps3_v2_rx_valid_total", "Valid SYN5 v2 packets received", v.RxValid)
	writeCounter("syn4ps3_v2_tx_ok_total", "Valid SYN5 v2 responses transmitted", v.TxOK)
	writeCounter("syn4ps3_v2_policy_drop_total", "Packets dropped by OP_POLICY_ENFORCE", v.PolicyDrop)
	writeCounter("syn4ps3_v2_inline_allow_total", "Live flow packets allowed by autonomous inline ML", v.InlineAllow)
	writeCounter("syn4ps3_v2_inline_drop_total", "Live flow packets dropped by autonomous inline ML", v.InlineDrop)
	writeCounter("syn4ps3_v2_allowlist_pass_total", "Live flow packets bypassed via LPM CIDR allowlist", v.AllowlistPass)
	writeCounter("syn4ps3_v2_tail_calls_total", "Total MLP stage tail-calls executed", v.TailCalls)
	writeCounter("syn4ps3_v2_weight_updates_total", "Authenticated OP_WEIGHT_DELTA updates applied", v.WeightUpdate)
	writeCounter("syn4ps3_v2_policy_sets_total", "Authenticated OP_POLICY_SET updates applied", v.PolicySet)
	writeCounter("syn4ps3_v2_flow_resets_total", "Authenticated OP_FLOW_RESET commands applied", v.FlowReset)
	writeCounter("syn4ps3_v2_auth_fail_total", "SipHash-2-4 authentication or replay-window rejections", v.AuthFail)
	writeCounter("syn4ps3_v2_flow_packets_total", "Live passing flow packets tracked in v2_flow_map", v.FlowPackets)
	writeCounter("syn4ps3_v2_ring_emit_total", "Ringbuf telemetry events emitted", v.RingEmit)
	writeCounter("syn4ps3_v2_ring_drop_total", "Ringbuf events dropped due to full v2_events_rb", v.RingDrop)
	writeCounter("syn4ps3_v2_ring_drop_swarm_total", "Swarm events dropped due to full v2_swarm_rb", v.RingDropSwarm)
	writeCounter("syn4ps3_v2_ring_drop_fwd_total", "Forward fallback events dropped due to full v2_fwd_rb", v.RingDropFwd)
	writeCounter("syn4ps3_v2_swarm_dispatch_total", "Authenticated OP_SWARM_INTENT dispatches", v.SwarmDispatch)
	writeCounter("syn4ps3_v2_swarm_reject_total", "Low-confidence OP_SWARM_INTENT rejections", v.SwarmReject)
	writeCounter("syn4ps3_v2_plugin_calls_total", "Dynamic eBPF plugin invocations", v.PluginCalls)
	writeCounter("syn4ps3_v2_plugin_misses_total", "Dynamic eBPF plugin empty-slot misses", v.PluginMisses)
	writeCounter("syn4ps3_v2_xdp_forward_total", "Zero-copy OP_SWARM_FORWARD hops executed", v.XDPForward)
	writeCounter("syn4ps3_v2_fib_hits_total", "bpf_fib_lookup L2/L3 cache hits", v.FIBHits)
	writeCounter("syn4ps3_v2_fib_fallback_total", "Cold-ARP v2_fwd_rb userspace fallbacks", v.FIBFallback)
	writeCounter("syn4ps3_v2_flow_errors_total", "v2_flow_map update errors", v.FlowErr)
	writeCounter("syn4ps3_v2_errors_total", "Internal datapath map/lookup errors", v.Err)

	if len(snap.Plugins) > 0 {
		fmt.Fprintln(w, "# HELP syn4ps3_v2_plugin_active Whether a dynamic eBPF plugin slot is loaded (1=active, 0=empty)")
		fmt.Fprintln(w, "# TYPE syn4ps3_v2_plugin_active gauge")
		for _, p := range snap.Plugins {
			act := 0
			if p.Active {
				act = 1
			}
			fmt.Fprintf(w, "syn4ps3_v2_plugin_active{%s,slot=\"%d\"} %d\n", baseLabels, p.Slot, act)
		}
		fmt.Fprintln(w, "# HELP syn4ps3_v2_plugin_hits_total Cumulative executions per plugin slot")
		fmt.Fprintln(w, "# TYPE syn4ps3_v2_plugin_hits_total counter")
		for _, p := range snap.Plugins {
			fmt.Fprintf(w, "syn4ps3_v2_plugin_hits_total{%s,slot=\"%d\"} %d\n", baseLabels, p.Slot, p.Hits)
		}
		fmt.Fprintln(w, "# HELP syn4ps3_v2_plugin_anomaly_hits_total Cumulative anomaly hits per plugin slot")
		fmt.Fprintln(w, "# TYPE syn4ps3_v2_plugin_anomaly_hits_total counter")
		for _, p := range snap.Plugins {
			fmt.Fprintf(w, "syn4ps3_v2_plugin_anomaly_hits_total{%s,slot=\"%d\"} %d\n", baseLabels, p.Slot, p.AnomalyHits)
		}
		fmt.Fprintln(w, "# HELP syn4ps3_v2_plugin_ewma_score Q8 fixed-point EWMA score per plugin slot")
		fmt.Fprintln(w, "# TYPE syn4ps3_v2_plugin_ewma_score gauge")
		for _, p := range snap.Plugins {
			fmt.Fprintf(w, "syn4ps3_v2_plugin_ewma_score{%s,slot=\"%d\"} %d\n", baseLabels, p.Slot, p.EWMAScore)
		}
		fmt.Fprintln(w, "# HELP syn4ps3_v2_plugin_adapt_events_total Autonomous in-kernel adaptation triggers per plugin slot")
		fmt.Fprintln(w, "# TYPE syn4ps3_v2_plugin_adapt_events_total counter")
		for _, p := range snap.Plugins {
			fmt.Fprintf(w, "syn4ps3_v2_plugin_adapt_events_total{%s,slot=\"%d\"} %d\n", baseLabels, p.Slot, p.AdaptEvents)
		}
	}

	if snap.Sys != nil {
		s := snap.Sys
		writeCounter("syn4ps3_sys_events_total", "Sys tracer events processed", s.EventsTotal)
		writeCounter("syn4ps3_sys_evals_total", "Sys model evaluations executed", s.EvalCount)
		writeCounter("syn4ps3_sys_alerts_total", "Sys anomaly alerts raised", s.AlertCount)
		writeCounter("syn4ps3_sys_lsm_deny_total", "Sys events denied via LSM", s.LSMDeny)
		writeCounter("syn4ps3_sys_sig_stop_total", "Sys events stopped via SIGSTOP", s.SigStop)
		writeCounter("syn4ps3_sys_sig_kill_total", "Sys events killed via SIGKILL", s.SigKill)
		writeCounter("syn4ps3_sys_allowlist_skip_total", "Sys events skipped by allowlist", s.AllowlistSkip)
		writeCounter("syn4ps3_sys_inode_allow_skip_total", "Sys events skipped by inode allowlist", s.InodeAllowSkip)
		writeCounter("syn4ps3_sys_cgroup_taint_total", "Sys events tainted by cgroup mismatch", s.CgroupTaint)
		writeCounter("syn4ps3_sys_reentrant_skip_total", "Sys events skipped as reentrant/self", s.ReentrantSkip)
		writeCounter("syn4ps3_sys_ring_emit_total", "Sys ringbuf events emitted", s.RingEmit)
		writeCounter("syn4ps3_sys_ring_drop_total", "Sys ringbuf events dropped", s.RingDrop)
		writeCounter("syn4ps3_sys_cred_drift_total", "Sys credential drift hits", s.CredDriftHits)
		writeCounter("syn4ps3_sys_mem_anom_total", "Sys memory anomaly hits", s.MemAnomHits)
		writeCounter("syn4ps3_sys_scope_bypass_total", "Sys scope bypass events", s.ScopeBypass)
		writeCounter("syn4ps3_sys_errors_total", "Sys tracer internal errors", s.Err)
		writeCounter("syn4ps3_sys_fast_filter_skip_total", "Sys events skipped by the fast pre-filter", s.FastFilterSkip)
		writeCounter("syn4ps3_sys_xdp_peer_taint_total", "Sys events tainted by XDP suspect peer map", s.XDPPeerTaint)
		writeCounter("syn4ps3_sys_canary_rollback_total", "Automatic sys_model canary rollbacks", snap.SysCanaryRollbacks)
		writeCounter("syn4ps3_sys_sink_delivered_total", "Sys alerts delivered to external durable alert sink", snap.SysSinkDelivered)
		writeCounter("syn4ps3_sys_sink_spooled_total", "Sys alerts spooled to bounded disk queue on outage", snap.SysSinkSpooled)
		writeCounter("syn4ps3_sys_sink_errors_total", "Sys alert sink delivery errors", snap.SysSinkErrors)
		writeCounter("syn4ps3_sys_autopilot_promotions_total", "Cgroups automatically promoted from audit to LSM by autopilot", snap.SysAutopilotPromotions)
		writeCounter("syn4ps3_sys_autopilot_reversions_total", "Cgroups automatically reverted from LSM to audit by autopilot", snap.SysAutopilotReversions)
		writeCounter("syn4ps3_sys_k8s_sync_errors_total", "Failed Kubernetes API pod sync attempts under --k8s-auto", snap.SysK8sSyncErrors)

		lsm := 0
		if s.LSMAttached {
			lsm = 1
		}
		fmt.Fprintln(w, "# HELP syn4ps3_sys_lsm_attached Whether the sys LSM program is attached (1=attached, 0=not)")
		fmt.Fprintln(w, "# TYPE syn4ps3_sys_lsm_attached gauge")
		fmt.Fprintf(w, "syn4ps3_sys_lsm_attached{%s} %d\n", baseLabels, lsm)

		if snap.SysModelSHA256 != "" {
			fmt.Fprintln(w, "# HELP syn4ps3_sys_model_info Active sys_model SHA-256 digest")
			fmt.Fprintln(w, "# TYPE syn4ps3_sys_model_info gauge")
			fmt.Fprintf(w, "syn4ps3_sys_model_info{%s,sha256=\"%s\"} 1\n", baseLabels, escapeLabel(snap.SysModelSHA256))
		}
	}
}
