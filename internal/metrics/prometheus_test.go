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
