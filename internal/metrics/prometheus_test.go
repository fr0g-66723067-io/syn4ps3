package metrics

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
)

func TestPrometheusServerEndpointsAndExposition(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := Start(ctx, "127.0.0.1:0", func() (Snapshot, error) {
		return Snapshot{
			Node: "edge-1",
			Mode: "v2-udp",
			V2: synbpf.V2Stats{
				RxValid:      42,
				TxOK:         40,
				PolicyDrop:   2,
				WeightUpdate: 1,
				AuthFail:     3,
			},
			Plugins: []synbpf.PluginSlotTelemetry{
				{Slot: 0, Active: true, Hits: 10, AnomalyHits: 2, EWMAScore: 184, AdaptEvents: 1},
			},
		}, nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	// Healthz
	resp, err := http.Get("http://" + srv.Addr() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		t.Fatalf("unexpected /healthz: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Metrics
	mResp, err := http.Get("http://" + srv.Addr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || !strings.Contains(mResp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected /metrics headers: status=%d ct=%q", mResp.StatusCode, mResp.Header.Get("Content-Type"))
	}
	text := string(mBody)
	for _, want := range []string{
		`syn4ps3_v2_rx_valid_total{node="edge-1",mode="v2-udp"} 42`,
		`syn4ps3_v2_policy_drop_total{node="edge-1",mode="v2-udp"} 2`,
		`syn4ps3_v2_auth_fail_total{node="edge-1",mode="v2-udp"} 3`,
		`syn4ps3_v2_plugin_active{node="edge-1",mode="v2-udp",slot="0"} 1`,
		`syn4ps3_v2_plugin_ewma_score{node="edge-1",mode="v2-udp",slot="0"} 184`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing expected metric line %q in:\n%s", want, text)
		}
	}

	// Non-GET rejected
	pResp, err := http.Post("http://"+srv.Addr()+"/metrics", "text/plain", nil)
	if err != nil {
		t.Fatalf("POST /metrics: %v", err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /metrics, got %d", pResp.StatusCode)
	}
}

func TestWritePrometheusSysNilUnchanged(t *testing.T) {
	var buf strings.Builder
	WritePrometheus(&buf, Snapshot{Node: "edge-1", Mode: "v2-udp"})
	if strings.Contains(buf.String(), "syn4ps3_sys_") {
		t.Fatalf("unexpected sys metrics when Sys is nil:\n%s", buf.String())
	}
}

func TestWritePrometheusSysMetrics(t *testing.T) {
	var buf strings.Builder
	WritePrometheus(&buf, Snapshot{
		Node: "edge-1",
		Mode: "sys-ebpf",
		Sys: &synbpf.SysStats{
			EventsTotal:    100,
			EvalCount:      80,
			AlertCount:     12,
			LSMDeny:        7,
			SigStop:        3,
			SigKill:        2,
			AllowlistSkip:  20,
			InodeAllowSkip: 13,
			CgroupTaint:    17,
			ReentrantSkip:  5,
			RingEmit:       60,
			RingDrop:       4,
			CredDriftHits:  6,
			MemAnomHits:    9,
			ScopeBypass:    11,
			Err:            1,
			FastFilterSkip: 23,
			XDPPeerTaint:   14,
			LSMAttached:    true,
		},
		SysCanaryRollbacks:     2,
		SysSinkDelivered:       31,
		SysSinkSpooled:         4,
		SysSinkErrors:          2,
		SysAutopilotPromotions: 3,
		SysAutopilotReversions: 1,
	})
	text := buf.String()
	for _, want := range []string{
		`syn4ps3_sys_events_total{node="edge-1",mode="sys-ebpf"} 100`,
		`syn4ps3_sys_evals_total{node="edge-1",mode="sys-ebpf"} 80`,
		`syn4ps3_sys_alerts_total{node="edge-1",mode="sys-ebpf"} 12`,
		`syn4ps3_sys_lsm_deny_total{node="edge-1",mode="sys-ebpf"} 7`,
		`syn4ps3_sys_sig_stop_total{node="edge-1",mode="sys-ebpf"} 3`,
		`syn4ps3_sys_sig_kill_total{node="edge-1",mode="sys-ebpf"} 2`,
		`syn4ps3_sys_allowlist_skip_total{node="edge-1",mode="sys-ebpf"} 20`,
		`syn4ps3_sys_inode_allow_skip_total{node="edge-1",mode="sys-ebpf"} 13`,
		`syn4ps3_sys_cgroup_taint_total{node="edge-1",mode="sys-ebpf"} 17`,
		`syn4ps3_sys_reentrant_skip_total{node="edge-1",mode="sys-ebpf"} 5`,
		`syn4ps3_sys_ring_emit_total{node="edge-1",mode="sys-ebpf"} 60`,
		`syn4ps3_sys_ring_drop_total{node="edge-1",mode="sys-ebpf"} 4`,
		`syn4ps3_sys_cred_drift_total{node="edge-1",mode="sys-ebpf"} 6`,
		`syn4ps3_sys_mem_anom_total{node="edge-1",mode="sys-ebpf"} 9`,
		`syn4ps3_sys_scope_bypass_total{node="edge-1",mode="sys-ebpf"} 11`,
		`syn4ps3_sys_errors_total{node="edge-1",mode="sys-ebpf"} 1`,
		`syn4ps3_sys_fast_filter_skip_total{node="edge-1",mode="sys-ebpf"} 23`,
		`syn4ps3_sys_xdp_peer_taint_total{node="edge-1",mode="sys-ebpf"} 14`,
		`syn4ps3_sys_canary_rollback_total{node="edge-1",mode="sys-ebpf"} 2`,
		`syn4ps3_sys_sink_delivered_total{node="edge-1",mode="sys-ebpf"} 31`,
		`syn4ps3_sys_sink_spooled_total{node="edge-1",mode="sys-ebpf"} 4`,
		`syn4ps3_sys_sink_errors_total{node="edge-1",mode="sys-ebpf"} 2`,
		`syn4ps3_sys_autopilot_promotions_total{node="edge-1",mode="sys-ebpf"} 3`,
		`syn4ps3_sys_autopilot_reversions_total{node="edge-1",mode="sys-ebpf"} 1`,
		`syn4ps3_sys_lsm_attached{node="edge-1",mode="sys-ebpf"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing expected sys metric line %q in:\n%s", want, text)
		}
	}

	var buf2 strings.Builder
	WritePrometheus(&buf2, Snapshot{Node: "n", Mode: "m", Sys: &synbpf.SysStats{LSMAttached: false}})
	if !strings.Contains(buf2.String(), `syn4ps3_sys_lsm_attached{node="n",mode="m"} 0`) {
		t.Fatalf("expected lsm_attached gauge 0:\n%s", buf2.String())
	}
}

func TestPrometheusServerSysModelInfoAndCanaryRollback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := Start(ctx, "127.0.0.1:0", func() (Snapshot, error) {
		return Snapshot{
			Node: "edge-2",
			Mode: "sys-ebpf",
			Sys:  &synbpf.SysStats{FastFilterSkip: 9, XDPPeerTaint: 4},
		}, nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()
	srv.SetSysModelSHA256("deadbeef")
	srv.IncSysCanaryRollback()
	srv.IncSysCanaryRollback()

	resp, err := http.Get("http://" + srv.Addr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	text := string(body)
	for _, want := range []string{
		`syn4ps3_sys_fast_filter_skip_total{node="edge-2",mode="sys-ebpf"} 9`,
		`syn4ps3_sys_xdp_peer_taint_total{node="edge-2",mode="sys-ebpf"} 4`,
		`syn4ps3_sys_canary_rollback_total{node="edge-2",mode="sys-ebpf"} 2`,
		`syn4ps3_sys_model_info{node="edge-2",mode="sys-ebpf",sha256="deadbeef"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing expected metric line %q in:\n%s", want, text)
		}
	}
}
