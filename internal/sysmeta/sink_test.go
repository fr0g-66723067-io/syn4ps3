package sysmeta

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", msg)
}

func TestAlertSinkElasticBulkDelivery(t *testing.T) {
	var (
		mu       sync.Mutex
		path     string
		auth     string
		ctype    string
		bodyText string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		path = r.URL.Path
		auth = r.Header.Get("Authorization")
		ctype = r.Header.Get("Content-Type")
		bodyText = string(b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := NewAlertSink(AlertSinkConfig{
		URL:           srv.URL,
		Format:        "elastic-bulk",
		IndexName:     "custom-idx",
		AuthHeader:    "ApiKey secret-token",
		BatchSize:     10,
		FlushInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAlertSink: %v", err)
	}
	sink.Start(context.Background())
	defer sink.Close()

	docs := []string{`{"event":"a"}`, `{"event":"b"}`}
	for _, d := range docs {
		if !sink.Enqueue([]byte(d)) {
			t.Fatalf("Enqueue(%s) returned false", d)
		}
	}
	waitFor(t, 2*time.Second, func() bool { return sink.Stats().Delivered == uint64(len(docs)) }, "delivery")

	mu.Lock()
	defer mu.Unlock()
	if path != "/_bulk" {
		t.Fatalf("path = %q, want /_bulk", path)
	}
	if auth != "ApiKey secret-token" {
		t.Fatalf("Authorization = %q", auth)
	}
	if ctype != "application/x-ndjson" {
		t.Fatalf("Content-Type = %q", ctype)
	}
	want := "{\"index\":{\"_index\":\"custom-idx\"}}\n{\"event\":\"a\"}\n" +
		"{\"index\":{\"_index\":\"custom-idx\"}}\n{\"event\":\"b\"}\n"
	if bodyText != want {
		t.Fatalf("bulk body = %q, want %q", bodyText, want)
	}
	if st := sink.Stats(); st.Delivered != 2 || st.Errors != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestAlertSinkOTLPDelivery(t *testing.T) {
	var (
		mu   sync.Mutex
		body []byte
		path string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		body = b
		path = r.URL.Path
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := NewAlertSink(AlertSinkConfig{
		URL:           srv.URL + "/v1/logs",
		Format:        "otlp",
		BatchSize:     8,
		FlushInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAlertSink: %v", err)
	}
	sink.Start(context.Background())
	defer sink.Close()

	lines := []string{`{"n":1}`, `{"n":2}`}
	for _, l := range lines {
		if !sink.Enqueue([]byte(l)) {
			t.Fatalf("Enqueue(%s) returned false", l)
		}
	}
	waitFor(t, 2*time.Second, func() bool { return sink.Stats().Delivered == 2 }, "otlp delivery")

	mu.Lock()
	defer mu.Unlock()
	if path != "/v1/logs" {
		t.Fatalf("path = %q", path)
	}
	var env struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue string `json:"stringValue"`
					} `json:"value"`
				} `json:"attributes"`
			} `json:"resource"`
			ScopeLogs []struct {
				Scope struct {
					Name string `json:"name"`
				} `json:"scope"`
				LogRecords []struct {
					Body struct {
						StringValue string `json:"stringValue"`
					} `json:"body"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unmarshal otlp: %v (%s)", err, body)
	}
	if len(env.ResourceLogs) != 1 {
		t.Fatalf("resourceLogs len = %d", len(env.ResourceLogs))
	}
	rl := env.ResourceLogs[0]
	if len(rl.Resource.Attributes) != 1 || rl.Resource.Attributes[0].Key != "service.name" ||
		rl.Resource.Attributes[0].Value.StringValue != "syn4ps3-sys" {
		t.Fatalf("resource attributes = %+v", rl.Resource.Attributes)
	}
	if len(rl.ScopeLogs) != 1 || rl.ScopeLogs[0].Scope.Name != "syn4ps3" {
		t.Fatalf("scopeLogs = %+v", rl.ScopeLogs)
	}
	recs := rl.ScopeLogs[0].LogRecords
	if len(recs) != len(lines) {
		t.Fatalf("logRecords len = %d, want %d", len(recs), len(lines))
	}
	for i, l := range lines {
		if recs[i].Body.StringValue != l {
			t.Fatalf("logRecord[%d] = %q, want %q", i, recs[i].Body.StringValue, l)
		}
	}
}

func TestAlertSinkOutageSpoolAndReplay(t *testing.T) {
	var (
		mu       sync.Mutex
		requests int
		received []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		reqNum := requests
		mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		if reqNum <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if line != "" {
				mu.Lock()
				received = append(received, line)
				mu.Unlock()
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	spoolDir := t.TempDir()
	sink, err := NewAlertSink(AlertSinkConfig{
		URL:           srv.URL,
		Format:        "webhook",
		SpoolDir:      spoolDir,
		SpoolMaxBytes: 1 << 20,
		BatchSize:     4,
		FlushInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAlertSink: %v", err)
	}
	sink.Start(context.Background())
	defer sink.Close()

	const n = 5
	lines := []string{
		`{"seq":0}`, `{"seq":1}`, `{"seq":2}`, `{"seq":3}`, `{"seq":4}`,
	}
	for _, l := range lines {
		if !sink.Enqueue([]byte(l)) {
			t.Fatalf("Enqueue(%s) returned false", l)
		}
	}

	spoolPath := filepath.Join(spoolDir, spoolFileName)
	// Observe outage: spool file appears and counters advance while server 503s.
	waitFor(t, 3*time.Second, func() bool {
		st := sink.Stats()
		if st.Spooled == 0 || st.Errors == 0 {
			return false
		}
		fi, err := os.Stat(spoolPath)
		return err == nil && fi.Size() > 0
	}, "spool to be populated during outage")

	// Wait for replay after the server recovers.
	waitFor(t, 5*time.Second, func() bool {
		return sink.Stats().Delivered == n
	}, "all alerts replayed")

	mu.Lock()
	got := append([]string(nil), received...)
	mu.Unlock()
	if len(got) != n {
		t.Fatalf("received %d lines (%v), want %d", len(got), got, n)
	}
	for i, l := range lines {
		if got[i] != l {
			t.Fatalf("received[%d] = %q, want %q (order %v)", i, got[i], l, got)
		}
	}

	fi, err := os.Stat(spoolPath)
	if err != nil {
		t.Fatalf("stat spool: %v", err)
	}
	if fi.Size() != 0 {
		t.Fatalf("spool size = %d, want 0 after replay", fi.Size())
	}
	st := sink.Stats()
	if st.Delivered != n {
		t.Fatalf("Delivered = %d, want %d", st.Delivered, n)
	}
	if st.Spooled == 0 {
		t.Fatalf("Spooled = 0, want > 0")
	}
	if st.Errors == 0 {
		t.Fatalf("Errors = 0, want > 0")
	}
	if st.SpoolBytes != 0 {
		t.Fatalf("SpoolBytes = %d, want 0", st.SpoolBytes)
	}
}

func TestAlertSinkMemoryOnlyRetry(t *testing.T) {
	var attempts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := NewAlertSink(AlertSinkConfig{
		URL:           srv.URL,
		Format:        "webhook",
		SpoolDir:      "", // memory-only retry
		BatchSize:     4,
		FlushInterval: 10 * time.Millisecond,
		QueueSize:     8,
	})
	if err != nil {
		t.Fatalf("NewAlertSink: %v", err)
	}
	sink.Start(context.Background())
	defer sink.Close()

	docs := []string{`{"event":"m1"}`, `{"event":"m2"}`}
	for _, d := range docs {
		if !sink.Enqueue([]byte(d)) {
			t.Fatalf("Enqueue(%s) returned false", d)
		}
	}

	waitFor(t, 5*time.Second, func() bool {
		return sink.Stats().Delivered == uint64(len(docs))
	}, "memory-only retry delivery")
	if attempts.Load() < 3 {
		t.Fatalf("attempts = %d, want >= 3", attempts.Load())
	}
	if st := sink.Stats(); st.Dropped != 0 {
		t.Fatalf("stats = %+v, want Dropped=0", st)
	}
}

func TestAlertSinkMTLSDelivery(t *testing.T) {
	dir := t.TempDir()

	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return k
	}
	writePEM := func(name, blockType string, der []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	writeKey := func(name string, k *ecdsa.PrivateKey) string {
		t.Helper()
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		return writePEM(name, "EC PRIVATE KEY", der)
	}

	caKey := newKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca-6b"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caFile := writePEM("ca.pem", "CERTIFICATE", caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	serverKey := newKey()
	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	serverCert := tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}

	clientKey := newKey()
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "test-client-6b"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	clientCertFile := writePEM("client.pem", "CERTIFICATE", clientDER)
	clientKeyFile := writeKey("client-key.pem", clientKey)

	var received atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	srv.StartTLS()
	defer srv.Close()

	// 1. Half-configured client cert must fail fast.
	if _, err := NewAlertSink(AlertSinkConfig{
		URL:            srv.URL,
		Format:         "webhook",
		CACertFile:     caFile,
		ClientCertFile: clientCertFile,
	}); err == nil {
		t.Fatal("NewAlertSink succeeded with ClientCertFile but no ClientKeyFile")
	}

	// 2. CA-only client fails the mTLS handshake.
	noCertSink, err := NewAlertSink(AlertSinkConfig{
		URL:           srv.URL,
		Format:        "webhook",
		CACertFile:    caFile,
		FlushInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAlertSink (CA only): %v", err)
	}
	noCertSink.Start(context.Background())
	noCertSink.Enqueue([]byte(`{"event":"no-client-cert"}`))
	waitFor(t, 3*time.Second, func() bool { return noCertSink.Stats().Errors > 0 }, "mTLS handshake failure")
	if st := noCertSink.Stats(); st.Delivered != 0 {
		t.Fatalf("CA-only stats = %+v, want Delivered=0", st)
	}
	_ = noCertSink.Close()
	if received.Load() != 0 {
		t.Fatalf("server received %d requests without client cert, want 0", received.Load())
	}

	// 3. Full mTLS succeeds.
	sink, err := NewAlertSink(AlertSinkConfig{
		URL:            srv.URL,
		Format:         "webhook",
		CACertFile:     caFile,
		ClientCertFile: clientCertFile,
		ClientKeyFile:  clientKeyFile,
		FlushInterval:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAlertSink (mTLS): %v", err)
	}
	sink.Start(context.Background())
	defer sink.Close()
	sink.Enqueue([]byte(`{"event":"mtls-1"}`))
	sink.Enqueue([]byte(`{"event":"mtls-2"}`))
	waitFor(t, 3*time.Second, func() bool { return sink.Stats().Delivered == 2 }, "mTLS delivery")
	if st := sink.Stats(); st.Delivered != 2 || st.Errors != 0 {
		t.Fatalf("mTLS stats = %+v, want Delivered=2 Errors=0", st)
	}
}

func TestAlertSinkSpoolMaxBytesCap(t *testing.T) {
	var reqs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	spoolDir := t.TempDir()
	const maxBytes = int64(256)
	sink, err := NewAlertSink(AlertSinkConfig{
		URL:           srv.URL,
		Format:        "webhook",
		SpoolDir:      spoolDir,
		SpoolMaxBytes: maxBytes,
		BatchSize:     4,
		FlushInterval: 10 * time.Millisecond,
		QueueSize:     4,
	})
	if err != nil {
		t.Fatalf("NewAlertSink: %v", err)
	}
	sink.Start(context.Background())
	defer sink.Close()

	// Enqueue many lines far larger than the spool cap.
	payload := strings.Repeat("x", 60)
	for range 50 {
		sink.Enqueue([]byte(`{"pad":"` + payload + `"}`))
	}

	spoolPath := filepath.Join(spoolDir, spoolFileName)
	waitFor(t, 3*time.Second, func() bool {
		st := sink.Stats()
		return st.Errors > 0 && st.SpoolBytes > 0
	}, "spool write")

	// Give the worker time for several failed flush attempts.
	time.Sleep(300 * time.Millisecond)

	fi, err := os.Stat(spoolPath)
	if err != nil {
		t.Fatalf("stat spool: %v", err)
	}
	if fi.Size() > maxBytes {
		t.Fatalf("spool size = %d, exceeds cap %d", fi.Size(), maxBytes)
	}
	if st := sink.Stats(); st.SpoolBytes > maxBytes {
		t.Fatalf("Stats().SpoolBytes = %d, exceeds cap %d", st.SpoolBytes, maxBytes)
	}
	if reqs.Load() == 0 {
		t.Fatalf("expected at least one delivery attempt")
	}
}

func TestAlertSinkMTLSClientCertHotReload(t *testing.T) {
	dir := t.TempDir()

	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return k
	}
	writePEM := func(path, blockType string, der []byte) {
		t.Helper()
		data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	writeKey := func(path string, k *ecdsa.PrivateKey) {
		t.Helper()
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		writePEM(path, "EC PRIVATE KEY", der)
	}

	caKey := newKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca-reload"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	writePEM(caFile, "CERTIFICATE", caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	serverKey := newKey()
	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	serverCert := tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}

	issueClient := func(serial int64, cn, certPath, keyPath string) {
		t.Helper()
		k := newKey()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create client %s: %v", cn, err)
		}
		writePEM(certPath, "CERTIFICATE", der)
		writeKey(keyPath, k)
	}

	clientCertFile := filepath.Join(dir, "client.pem")
	clientKeyFile := filepath.Join(dir, "client-key.pem")
	issueClient(3, "client-v1", clientCertFile, clientKeyFile)

	var mu sync.Mutex
	var seenCNs []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			mu.Lock()
			seenCNs = append(seenCNs, r.TLS.PeerCertificates[0].Subject.CommonName)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	srv.StartTLS()
	defer srv.Close()

	sink, err := NewAlertSink(AlertSinkConfig{
		URL:            srv.URL,
		Format:         "webhook",
		CACertFile:     caFile,
		ClientCertFile: clientCertFile,
		ClientKeyFile:  clientKeyFile,
		FlushInterval:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAlertSink: %v", err)
	}
	sink.Start(context.Background())
	defer sink.Close()

	sink.Enqueue([]byte(`{"event":"before-rotation"}`))
	waitFor(t, 3*time.Second, func() bool { return sink.Stats().Delivered == 1 }, "first mTLS delivery")

	// Rotate client cert on disk with bumped mtime and trigger ReloadTLS.
	issueClient(4, "client-v2", clientCertFile, clientKeyFile)
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(clientCertFile, future, future)
	_ = os.Chtimes(clientKeyFile, future, future)
	if err := sink.ReloadTLS(); err != nil {
		t.Fatalf("ReloadTLS: %v", err)
	}

	sink.Enqueue([]byte(`{"event":"after-rotation"}`))
	waitFor(t, 3*time.Second, func() bool { return sink.Stats().Delivered == 2 }, "post-rotation mTLS delivery")

	mu.Lock()
	got := append([]string(nil), seenCNs...)
	mu.Unlock()
	if len(got) < 2 || got[0] != "client-v1" || got[len(got)-1] != "client-v2" {
		t.Fatalf("observed mTLS client CNs = %v, want client-v1 -> client-v2", got)
	}
}
