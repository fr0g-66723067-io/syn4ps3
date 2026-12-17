package sysmeta

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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

func TestParsePodPolicyAnnotations(t *testing.T) {
	t.Run("all valid", func(t *testing.T) {
		p, ok := ParsePodPolicyAnnotations(map[string]string{
			AnnotationModelSlot:     "3",
			AnnotationEnforce:       "signal-stop",
			AnnotationConfThreshold: "255",
			AnnotationPolicyMask:    "0xFE",
		})
		if !ok {
			t.Fatal("expected ok")
		}
		if p.IsZero() {
			t.Fatal("IsZero() = true for populated policy")
		}
		if !p.HasModelSlot || p.ModelSlot != 3 {
			t.Errorf("ModelSlot = %v/%d, want 3", p.HasModelSlot, p.ModelSlot)
		}
		if p.Enforce != "signal-stop" {
			t.Errorf("Enforce = %q, want signal-stop", p.Enforce)
		}
		if !p.HasConfThreshold || p.ConfThreshold != 255 {
			t.Errorf("ConfThreshold = %v/%d, want 255", p.HasConfThreshold, p.ConfThreshold)
		}
		if !p.HasPolicyMask || p.PolicyMask != 0xFE {
			t.Errorf("PolicyMask = %v/%#x, want 0xFE", p.HasPolicyMask, p.PolicyMask)
		}
	})

	t.Run("decimal mask", func(t *testing.T) {
		p, ok := ParsePodPolicyAnnotations(map[string]string{AnnotationPolicyMask: "254"})
		if !ok || !p.HasPolicyMask || p.PolicyMask != 254 {
			t.Fatalf("decimal mask = %+v ok=%v, want 254", p, ok)
		}
	})

	t.Run("zero is valid", func(t *testing.T) {
		p, ok := ParsePodPolicyAnnotations(map[string]string{
			AnnotationModelSlot:     "0",
			AnnotationConfThreshold: "0",
			AnnotationPolicyMask:    "0",
		})
		if !ok || p.IsZero() {
			t.Fatalf("zero-valued annotations = %+v ok=%v, want valid non-zero struct", p, ok)
		}
		if !p.HasModelSlot || p.ModelSlot != 0 || !p.HasConfThreshold || p.ConfThreshold != 0 || !p.HasPolicyMask || p.PolicyMask != 0 {
			t.Fatalf("unexpected zero-valued annotations: %+v", p)
		}
	})

	t.Run("invalid values ignored", func(t *testing.T) {
		p, ok := ParsePodPolicyAnnotations(map[string]string{
			AnnotationModelSlot:     "4",
			AnnotationEnforce:       "bogus",
			AnnotationConfThreshold: "300",
			AnnotationPolicyMask:    "0x1ffffffff",
		})
		if ok {
			t.Fatalf("expected ok=false for all-invalid annotations, got %+v", p)
		}
		if !p.IsZero() {
			t.Fatalf("expected zero policy, got %+v", p)
		}
	})

	t.Run("mixed valid and invalid", func(t *testing.T) {
		p, ok := ParsePodPolicyAnnotations(map[string]string{
			AnnotationModelSlot:     "4",
			AnnotationEnforce:       "LSM",
			AnnotationConfThreshold: "300",
		})
		if !ok || p.IsZero() {
			t.Fatalf("expected partial valid policy, got %+v ok=%v", p, ok)
		}
		if p.HasModelSlot || p.HasConfThreshold {
			t.Fatalf("out-of-range values should be ignored: %+v", p)
		}
		if p.Enforce != "lsm" {
			t.Fatalf("Enforce = %q, want lsm", p.Enforce)
		}
	})

	t.Run("empty", func(t *testing.T) {
		p, ok := ParsePodPolicyAnnotations(nil)
		if ok || !p.IsZero() {
			t.Fatalf("empty annotations = %+v ok=%v, want zero,false", p, ok)
		}
	})
}

func TestK8sPodWatcherPolicyAnnotationSync(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake cgroupfs inode test requires linux")
	}
	const uid = "12345678-1234-1234-1234-123456789abc"
	const uidEsc = "12345678_1234_1234_1234_123456789abc"

	root := t.TempDir()
	cgDir := filepath.Join(root, "kubepods", "pod"+uidEsc, "abcdef0123456789")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatalf("mkdir cgroup: %v", err)
	}
	fi, err := os.Stat(cgDir)
	if err != nil {
		t.Fatalf("stat cgroup dir: %v", err)
	}
	cgID, ok := fileInode(fi)
	if !ok {
		t.Fatal("failed to read inode for cgroup dir")
	}

	var payload atomic.Value
	setPayload := func(items []map[string]any) {
		payload.Store(map[string]any{"items": items})
	}
	setPayload([]map[string]any{
		{
			"metadata": map[string]any{
				"uid": uidEsc, "namespace": "prod", "name": "web-0",
				"annotations": map[string]string{
					AnnotationModelSlot:     "2",
					AnnotationEnforce:       "lsm",
					AnnotationConfThreshold: "180",
					AnnotationPolicyMask:    "0xFE",
				},
			},
			"spec": map[string]any{"containers": []map[string]any{{"image": "nginx:1.27"}}},
		},
	})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload.Load())
	}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	r := NewResolver(root, "", time.Minute)
	var got map[uint64]PodCgroupPolicyUpdate
	var callbackCalls int
	w, err := NewK8sPodWatcher(K8sPodWatcherConfig{
		APIServer: srv.URL,
		Token:     "tok",
		CACertPEM: caPEM,
		NodeName:  "node-a",
		Resolver:  r,
		OnPolicySync: func(active map[uint64]PodCgroupPolicyUpdate) {
			callbackCalls++
			got = active
		},
	})
	if err != nil {
		t.Fatalf("NewK8sPodWatcher: %v", err)
	}

	// Initial sync: pod annotation parsed and mapped to its cgroup ID.
	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if callbackCalls != 1 {
		t.Fatalf("OnPolicySync calls = %d, want 1", callbackCalls)
	}
	upd, ok := got[cgID]
	if !ok {
		t.Fatalf("active policies missing cgroup %d: %+v", cgID, got)
	}
	if upd.Namespace != "prod" || upd.PodName != "web-0" || upd.PodUID != uid {
		t.Fatalf("update identity = %+v", upd)
	}
	if !upd.Policy.HasModelSlot || upd.Policy.ModelSlot != 2 || upd.Policy.Enforce != "lsm" ||
		!upd.Policy.HasConfThreshold || upd.Policy.ConfThreshold != 180 ||
		!upd.Policy.HasPolicyMask || upd.Policy.PolicyMask != 0xFE {
		t.Fatalf("update policy = %+v", upd.Policy)
	}
	meta, ok := r.Resolve(cgID)
	if !ok || meta.Policy == nil || meta.Policy.ModelSlot != 2 {
		t.Fatalf("resolver policy propagation = %+v, ok=%v", meta, ok)
	}

	// Annotation change: policy update reflects the new values.
	setPayload([]map[string]any{
		{
			"metadata": map[string]any{
				"uid": uidEsc, "namespace": "prod", "name": "web-0",
				"annotations": map[string]string{
					AnnotationModelSlot: "1",
					AnnotationEnforce:   "signal-kill",
				},
			},
			"spec": map[string]any{"containers": []map[string]any{{"image": "nginx:1.27"}}},
		},
	})
	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("second SyncOnce: %v", err)
	}
	upd, ok = got[cgID]
	if !ok {
		t.Fatalf("active policies missing cgroup %d after update: %+v", cgID, got)
	}
	if upd.Policy.ModelSlot != 1 || upd.Policy.Enforce != "signal-kill" ||
		upd.Policy.HasConfThreshold || upd.Policy.HasPolicyMask {
		t.Fatalf("updated policy = %+v", upd.Policy)
	}

	// Pod disappears: active map must no longer contain the cgroup.
	setPayload([]map[string]any{})
	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("third SyncOnce: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("active policies after pod removal = %+v, want empty", got)
	}
	if callbackCalls != 3 {
		t.Fatalf("OnPolicySync calls = %d, want 3", callbackCalls)
	}
}

func TestResolverCgroupIDsForPodUID(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake cgroupfs inode test requires linux")
	}
	const uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	const uidEsc = "aaaaaaaa_bbbb_cccc_dddd_eeeeeeeeeeee"
	root := t.TempDir()
	dir := filepath.Join(root, "kubepods", "pod"+uidEsc, "cid1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	wantID, ok := fileInode(fi)
	if !ok {
		t.Fatal("failed to read inode")
	}
	podFi, err := os.Stat(filepath.Join(root, "kubepods", "pod"+uidEsc))
	if err != nil {
		t.Fatalf("stat pod dir: %v", err)
	}
	podID, ok := fileInode(podFi)
	if !ok {
		t.Fatal("failed to read pod dir inode")
	}
	want := []uint64{podID, wantID}
	if want[0] > want[1] {
		want[0], want[1] = want[1], want[0]
	}
	r := NewResolver(root, "", time.Minute)
	ids := r.CgroupIDsForPodUID(uidEsc)
	if len(ids) != len(want) || ids[0] != want[0] || ids[1] != want[1] {
		t.Fatalf("CgroupIDsForPodUID(%q) = %v, want %v", uidEsc, ids, want)
	}
	if ids := r.CgroupIDsForPodUID(""); len(ids) != 0 {
		t.Fatalf("CgroupIDsForPodUID(empty) = %v, want empty", ids)
	}
	if ids := r.CgroupIDsForPodUID("00000000-0000-0000-0000-000000000000"); len(ids) != 0 {
		t.Fatalf("CgroupIDsForPodUID(unknown) = %v, want empty", ids)
	}
}

func TestK8sPodWatcherTokenRotationOn401AndMtime(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("tok-v1\n"), 0o600); err != nil {
		t.Fatalf("write tok-v1: %v", err)
	}

	var requiredTok atomic.Value
	requiredTok.Store("tok-v1")
	var lastAuth atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		lastAuth.Store(auth)
		want := "Bearer " + requiredTok.Load().(string)
		if auth != want {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("token expired"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	r := NewResolver(t.TempDir(), "", time.Minute)
	var errCount atomic.Int32
	w, err := NewK8sPodWatcher(K8sPodWatcherConfig{
		APIServer: srv.URL,
		TokenPath: tokFile,
		CACertPEM: caPEM,
		NodeName:  "node-a",
		Resolver:  r,
		OnSyncError: func(error) {
			errCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewK8sPodWatcher: %v", err)
	}

	// Initial sync succeeds with tok-v1.
	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce v1: %v", err)
	}
	if w.SyncErrors() != 0 {
		t.Fatalf("SyncErrors = %d, want 0", w.SyncErrors())
	}

	// Rotate token on disk AND expire tok-v1 on API server; keep mtime identical
	// to verify the 401 retry path even within the same filesystem timestamp tick.
	oldInfo, err := os.Stat(tokFile)
	if err != nil {
		t.Fatalf("stat tok: %v", err)
	}
	if err := os.WriteFile(tokFile, []byte("tok-v2\n"), 0o600); err != nil {
		t.Fatalf("write tok-v2: %v", err)
	}
	_ = os.Chtimes(tokFile, oldInfo.ModTime(), oldInfo.ModTime())
	requiredTok.Store("tok-v2")

	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce after 401 token rotation: %v", err)
	}
	if got := lastAuth.Load().(string); got != "Bearer tok-v2" {
		t.Fatalf("last Authorization = %q, want Bearer tok-v2", got)
	}
	if w.SyncErrors() != 0 {
		t.Fatalf("SyncErrors after transparent 401 retry = %d, want 0", w.SyncErrors())
	}

	// Rotate again with bumped mtime: watcher picks up tok-v3 proactively.
	if err := os.WriteFile(tokFile, []byte("tok-v3\n"), 0o600); err != nil {
		t.Fatalf("write tok-v3: %v", err)
	}
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(tokFile, future, future)
	requiredTok.Store("tok-v3")
	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce after mtime rotation: %v", err)
	}
	if got := lastAuth.Load().(string); got != "Bearer tok-v3" {
		t.Fatalf("last Authorization = %q, want Bearer tok-v3", got)
	}

	// If token is invalid even after reload, SyncOnce returns error and bumps SyncErrors.
	requiredTok.Store("tok-unrotated")
	if _, err := w.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected error when rotated token still unauthorized")
	}
	if w.SyncErrors() != 1 {
		t.Fatalf("SyncErrors = %d, want 1", w.SyncErrors())
	}
}

func TestK8sPodWatcherMultiContainerImages(t *testing.T) {
	const uid = "33333333-4444-5555-6666-777777777777"
	const appCID = "aaaa1111bbbb2222cccc3333dddd4444"
	const sidecarCID = "eeee5555ffff66660000777788889999"
	const initCID = "11112222333344445555666677778888"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"metadata": map[string]any{"uid": uid, "namespace": "prod", "name": "mesh-pod"},
					"spec": map[string]any{"containers": []map[string]any{
						{"image": "app:v1"},
						{"image": "envoy:v1"},
					}},
					"status": map[string]any{
						"containerStatuses": []map[string]any{
							{"containerID": "containerd://" + appCID, "image": "ghcr.io/org/app:v1"},
							{"containerID": "containerd://" + sidecarCID, "image": "docker.io/envoyproxy/envoy:v1.31"},
						},
						"initContainerStatuses": []map[string]any{
							{"containerID": "cri-o://" + initCID, "image": "busybox:1.36"},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	r := NewResolver(t.TempDir(), "", time.Minute)
	r.cache[101] = WorkloadMeta{CgroupID: 101, PodUID: uid, ContainerID: appCID}
	r.cache[102] = WorkloadMeta{CgroupID: 102, PodUID: uid, ContainerID: sidecarCID}
	r.cache[103] = WorkloadMeta{CgroupID: 103, PodUID: uid, ContainerID: initCID}
	r.cache[104] = WorkloadMeta{CgroupID: 104, PodUID: uid} // pod-level cgroup falls back to primary image

	w, err := NewK8sPodWatcher(K8sPodWatcherConfig{
		APIServer: srv.URL,
		Token:     "tok",
		CACertPEM: caPEM,
		Resolver:  r,
	})
	if err != nil {
		t.Fatalf("NewK8sPodWatcher: %v", err)
	}
	if _, err := w.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	checks := []struct {
		cgID      uint64
		wantImage string
	}{
		{101, "ghcr.io/org/app:v1"},
		{102, "docker.io/envoyproxy/envoy:v1.31"},
		{103, "busybox:1.36"},
		{104, "ghcr.io/org/app:v1"},
	}
	for _, tc := range checks {
		m, ok := r.Resolve(tc.cgID)
		if !ok {
			t.Fatalf("Resolve(%d) missed", tc.cgID)
		}
		if m.Image != tc.wantImage {
			t.Errorf("cgroup %d image = %q, want %q", tc.cgID, m.Image, tc.wantImage)
		}
	}
}
