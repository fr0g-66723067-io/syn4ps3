package sysmeta

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestK8sPodWatcherSyncOnce(t *testing.T) {
	const uid = "12345678-1234-1234-1234-123456789abc"
	const uidEsc = "12345678_1234_1234_1234_123456789abc"

	var sawAuth, sawSelector atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/pods" {
			if r.Header.Get("Authorization") == "Bearer test-token" {
				sawAuth.Store(true)
			}
			if r.URL.Query().Get("fieldSelector") == "spec.nodeName=node-a" {
				sawSelector.Store(true)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"metadata": map[string]any{"uid": uidEsc, "namespace": "prod", "name": "web-0"},
					"spec":     map[string]any{"containers": []map[string]any{{"image": "nginx:1.27"}}},
					"status": map[string]any{"containerStatuses": []map[string]any{
						{"image": "docker.io/library/nginx@sha256:abc"},
					}},
				},
				{
					"metadata": map[string]any{"uid": "22222222-2222-2222-2222-222222222222", "namespace": "dev", "name": "api-1"},
					"spec":     map[string]any{"containers": []map[string]any{{"image": "api:latest"}}},
				},
			},
		})
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})

	root := t.TempDir()
	r := NewResolver(root, "", time.Minute)
	// Seed a cached entry with an escaped pod UID to verify live enrichment.
	r.cache[42] = WorkloadMeta{
		CgroupID: 42,
		PodUID:   uidEsc,
	}

	w, err := NewK8sPodWatcher(K8sPodWatcherConfig{
		APIServer:  srv.URL,
		Token:      "test-token",
		CACertPEM:  caPEM,
		NodeName:   "node-a",
		Resolver:   r,
		HTTPClient: nil,
	})
	if err != nil {
		t.Fatalf("NewK8sPodWatcher: %v", err)
	}

	n, err := w.SyncOnce(context.Background())
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if n != 2 {
		t.Fatalf("SyncOnce synced %d pods, want 2", n)
	}
	if !sawAuth.Load() {
		t.Fatal("request missing expected Bearer token")
	}
	if !sawSelector.Load() {
		t.Fatal("request missing expected fieldSelector query")
	}

	meta, ok := r.Resolve(42)
	if !ok {
		t.Fatal("Resolve(42) missed")
	}
	wantUID := normalizePodUID(uidEsc)
	if meta.PodUID != wantUID || meta.Namespace != "prod" || meta.PodName != "web-0" {
		t.Errorf("resolver enrichment = %+v, want uid=%s ns=prod pod=web-0", meta, wantUID)
	}
	if meta.Image != "docker.io/library/nginx@sha256:abc" {
		t.Errorf("resolver image = %q, want status image", meta.Image)
	}

	// Verify pod metadata fallback to spec container image without status.
	r.cache[43] = WorkloadMeta{CgroupID: 43, PodUID: "22222222-2222-2222-2222-222222222222"}
	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("second SyncOnce: %v", err)
	}
	meta2, ok := r.Resolve(43)
	if !ok {
		t.Fatal("Resolve(43) missed")
	}
	if meta2.Image != "api:latest" || meta2.Namespace != "dev" || meta2.PodName != "api-1" {
		t.Errorf("second enrichment = %+v, want dev/api-1 api:latest", meta2)
	}

	// Without CACertPEM the self-signed httptest cert must fail verification.
	bad, err := NewK8sPodWatcher(K8sPodWatcherConfig{
		APIServer: srv.URL,
		Token:     "test-token",
		Resolver:  r,
	})
	if err != nil {
		t.Fatalf("NewK8sPodWatcher (no CA): %v", err)
	}
	if _, err := bad.SyncOnce(context.Background()); err == nil {
		t.Fatal("SyncOnce without CA unexpectedly succeeded")
	} else if !strings.Contains(strings.ToLower(err.Error()), "certificate") && !strings.Contains(strings.ToLower(err.Error()), "x509") {
		t.Logf("TLS failure error: %v", err)
	}

}

func TestK8sPodWatcherStart(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	r := NewResolver(t.TempDir(), "", time.Minute)
	w, err := NewK8sPodWatcher(K8sPodWatcherConfig{
		APIServer:    srv.URL,
		Token:        "tok",
		CACertPEM:    caPEM,
		NodeName:     "node-a",
		PollInterval: 10 * time.Millisecond,
		Resolver:     r,
	})
	if err != nil {
		t.Fatalf("NewK8sPodWatcher: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		w.Start(ctx)
		close(done)
	}()
	deadline := time.After(2 * time.Second)
	for calls.Load() < 2 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("Start only made %d syncs", calls.Load())
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after cancel")
	}
}

func TestNewK8sPodWatcherValidation(t *testing.T) {
	if _, err := NewK8sPodWatcher(K8sPodWatcherConfig{Resolver: NewResolver(t.TempDir(), "", time.Minute)}); err == nil {
		t.Fatal("expected error for empty APIServer")
	}
	if _, err := NewK8sPodWatcher(K8sPodWatcherConfig{APIServer: "https://example.invalid"}); err == nil {
		t.Fatal("expected error for nil Resolver")
	}
}
