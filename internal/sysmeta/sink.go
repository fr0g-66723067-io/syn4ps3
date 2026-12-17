package sysmeta

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultSinkFormat        = "webhook"
	defaultSinkIndexName     = "syn4ps3-sys-alerts"
	defaultSinkSpoolMaxBytes = int64(16 << 20)
	defaultSinkBatchSize     = 32
	defaultSinkFlushInterval = time.Second
	defaultSinkQueueSize     = 1024
	defaultSinkHTTPTimeout   = 5 * time.Second
	spoolFileName            = "spool.ndjson"
	minBackoff               = 200 * time.Millisecond
	maxBackoff               = 10 * time.Second
)

// AlertSinkConfig configures an AlertSink.
type AlertSinkConfig struct {
	// URL is the destination endpoint (required).
	URL string
	// Format selects the wire encoding: "webhook", "elastic-bulk" or "otlp".
	Format string
	// IndexName is used by "elastic-bulk" (default "syn4ps3-sys-alerts").
	IndexName string
	// AuthHeader is sent verbatim as the HTTP Authorization header when non-empty.
	AuthHeader string
	// SpoolDir holds the durable bounded NDJSON spool (spool.ndjson).
	// When empty, failed batches are retried in memory only.
	SpoolDir string
	// SpoolMaxBytes caps the on-disk spool size (default 16 MiB).
	SpoolMaxBytes int64
	// BatchSize is the maximum number of NDJSON lines per HTTP request.
	BatchSize int
	// FlushInterval is how often the worker drains queued/spooled lines.
	FlushInterval time.Duration
	// QueueSize bounds the in-memory non-blocking queue.
	QueueSize int
	// HTTPClient overrides the default client (5s timeout).
	HTTPClient *http.Client
	// CACertFile is an optional custom PEM root CA bundle for HTTPS endpoints.
	CACertFile string
	// ClientCertFile is an optional PEM client certificate for mTLS.
	ClientCertFile string
	// ClientKeyFile is an optional PEM client private key for mTLS.
	ClientKeyFile string
	// TLSInsecureSkipVerify disables server certificate verification (default false).
	TLSInsecureSkipVerify bool
}

// AlertSinkStats is a snapshot of sink counters.
type AlertSinkStats struct {
	Delivered  uint64
	Spooled    uint64
	Dropped    uint64
	Errors     uint64
	SpoolBytes int64
}

// AlertSink is a durable, non-blocking alert delivery sink with a bounded
// in-memory queue and an optional bounded on-disk NDJSON spool.
type AlertSink struct {
	cfg AlertSinkConfig

	clientMu     sync.RWMutex
	client       *http.Client
	customClient bool

	queue chan []byte

	spoolPath string
	spoolMu   sync.Mutex

	pendingMu sync.Mutex
	pending   [][]byte

	delivered atomic.Uint64
	spooled   atomic.Uint64
	dropped   atomic.Uint64
	errors    atomic.Uint64

	startOnce sync.Once
	closeOnce sync.Once
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

type clientCertReloader struct {
	certFile string
	keyFile  string

	mu      sync.Mutex
	cert    tls.Certificate
	certMod time.Time
	keyMod  time.Time
}

func newClientCertReloader(certFile, keyFile string) (*clientCertReloader, error) {
	r := &clientCertReloader{certFile: certFile, keyFile: keyFile}
	if err := r.loadLocked(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *clientCertReloader) loadLocked() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	if fi, serr := os.Stat(r.certFile); serr == nil {
		r.certMod = fi.ModTime()
	}
	if fi, serr := os.Stat(r.keyFile); serr == nil {
		r.keyMod = fi.ModTime()
	}
	r.cert = cert
	return nil
}

func (r *clientCertReloader) getClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	needReload := false
	if fi, err := os.Stat(r.certFile); err == nil && !fi.ModTime().Equal(r.certMod) {
		needReload = true
	}
	if fi, err := os.Stat(r.keyFile); err == nil && !fi.ModTime().Equal(r.keyMod) {
		needReload = true
	}
	if needReload {
		// Best-effort reload: if files are mid-rotation, keep serving the last
		// valid certificate instead of breaking delivery.
		_ = r.loadLocked()
	}
	c := r.cert
	return &c, nil
}

func buildSinkHTTPClient(cfg AlertSinkConfig) (*http.Client, error) {
	if cfg.CACertFile == "" && cfg.ClientCertFile == "" && cfg.ClientKeyFile == "" && !cfg.TLSInsecureSkipVerify {
		return &http.Client{Timeout: defaultSinkHTTPTimeout}, nil
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
	}
	if cfg.CACertFile != "" {
		pemData, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("sysmeta: read CA cert file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("sysmeta: no valid certificates found in CA cert file %q", cfg.CACertFile)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCertFile != "" {
		reloader, err := newClientCertReloader(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("sysmeta: load client cert/key: %w", err)
		}
		tlsCfg.GetClientCertificate = reloader.getClientCertificate
	}
	return &http.Client{
		Timeout: defaultSinkHTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

// NewAlertSink validates cfg, applies defaults and prepares the spool directory.
func NewAlertSink(cfg AlertSinkConfig) (*AlertSink, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("sysmeta: alert sink URL is required")
	}
	if cfg.Format == "" {
		cfg.Format = defaultSinkFormat
	}
	switch cfg.Format {
	case "webhook", "elastic-bulk", "otlp":
	default:
		return nil, fmt.Errorf("sysmeta: unsupported alert sink format %q", cfg.Format)
	}
	if cfg.IndexName == "" {
		cfg.IndexName = defaultSinkIndexName
	}
	if cfg.SpoolMaxBytes <= 0 {
		cfg.SpoolMaxBytes = defaultSinkSpoolMaxBytes
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultSinkBatchSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = defaultSinkFlushInterval
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultSinkQueueSize
	}
	if (cfg.ClientCertFile == "") != (cfg.ClientKeyFile == "") {
		return nil, errors.New("sysmeta: alert sink ClientCertFile and ClientKeyFile must both be set or both be empty")
	}
	client := cfg.HTTPClient
	customClient := client != nil
	if client == nil {
		var err error
		client, err = buildSinkHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
	}

	s := &AlertSink{
		cfg:          cfg,
		client:       client,
		customClient: customClient,
		queue:        make(chan []byte, cfg.QueueSize),
		stopCh:       make(chan struct{}),
	}
	if cfg.SpoolDir != "" {
		if err := os.MkdirAll(cfg.SpoolDir, 0o755); err != nil {
			return nil, fmt.Errorf("sysmeta: create spool dir: %w", err)
		}
		s.spoolPath = filepath.Join(cfg.SpoolDir, spoolFileName)
	}
	return s, nil
}

// Enqueue submits one JSON line without ever blocking the caller. If the
// in-memory queue is full it spills directly to the disk spool when
// configured, otherwise counts the line as dropped.
func (s *AlertSink) Enqueue(jsonLine []byte) bool {
	if len(jsonLine) == 0 {
		return true
	}
	line := append([]byte(nil), bytes.TrimSpace(jsonLine)...)
	if len(line) == 0 {
		return true
	}
	select {
	case s.queue <- line:
		return true
	default:
	}
	if s.spoolPath != "" {
		if n, err := s.appendSpool([][]byte{line}); err == nil && n > 0 {
			s.spooled.Add(1)
			return true
		}
	}
	s.dropped.Add(1)
	return false
}

// Start launches the background delivery worker. It is idempotent.
func (s *AlertSink) Start(ctx context.Context) {
	s.startOnce.Do(func() {
		s.wg.Add(1)
		go s.worker(ctx)
	})
}

// Close stops the worker, flushes queued lines best-effort and spills any
// undelivered lines to the disk spool when configured. Idempotent.
func (s *AlertSink) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()

	// Drain remaining in-memory lines.
	var remaining [][]byte
	for {
		select {
		case line := <-s.queue:
			remaining = append(remaining, line)
		default:
			goto drained
		}
	}
drained:
	s.pendingMu.Lock()
	if len(s.pending) > 0 {
		remaining = append(append([][]byte(nil), s.pending...), remaining...)
		s.pending = nil
	}
	s.pendingMu.Unlock()
	if len(remaining) == 0 {
		return nil
	}
	// Best-effort deliver in batches.
	for len(remaining) > 0 {
		n := min(len(remaining), s.cfg.BatchSize)
		batch := remaining[:n]
		if err := s.deliver(context.Background(), batch); err != nil {
			s.errors.Add(1)
			if s.spoolPath != "" {
				spooled, _ := s.appendSpool(remaining)
				s.spooled.Add(uint64(spooled))
				s.dropped.Add(uint64(len(remaining) - spooled))
			} else {
				s.dropped.Add(uint64(len(remaining)))
			}
			return nil
		}
		s.delivered.Add(uint64(n))
		remaining = remaining[n:]
	}
	return nil
}

// Stats returns a thread-safe snapshot of sink counters.
func (s *AlertSink) Stats() AlertSinkStats {
	st := AlertSinkStats{
		Delivered: s.delivered.Load(),
		Spooled:   s.spooled.Load(),
		Dropped:   s.dropped.Load(),
		Errors:    s.errors.Load(),
	}
	if s.spoolPath != "" {
		s.spoolMu.Lock()
		if fi, err := os.Stat(s.spoolPath); err == nil {
			st.SpoolBytes = fi.Size()
		}
		s.spoolMu.Unlock()
	}
	return st
}

func (s *AlertSink) worker(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()

	backoff := minBackoff
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
		}
		for {
			if ctx.Err() != nil || s.stopRequested() {
				return
			}
			if !s.hasWork() {
				break
			}
			if !s.flushOnce(ctx) {
				// Failed: wait backoff (interruptible) then retry.
				if !sleepCtx(ctx, s.stopCh, backoff) {
					return
				}
				backoff = min(backoff*2, maxBackoff)
				break
			}
			backoff = minBackoff
		}
	}
}

func (s *AlertSink) stopRequested() bool {
	select {
	case <-s.stopCh:
		return true
	default:
		return false
	}
}

func (s *AlertSink) hasWork() bool {
	if len(s.queue) > 0 {
		return true
	}
	s.pendingMu.Lock()
	hasPending := len(s.pending) > 0
	s.pendingMu.Unlock()
	if hasPending {
		return true
	}
	if s.spoolPath != "" {
		s.spoolMu.Lock()
		fi, err := os.Stat(s.spoolPath)
		s.spoolMu.Unlock()
		if err == nil && fi.Size() > 0 {
			return true
		}
	}
	return false
}

// flushOnce sends one batch (spooled lines first, then queued lines).
// It returns true on success or when there was nothing to send.
func (s *AlertSink) flushOnce(ctx context.Context) bool {
	var spoolLines [][]byte
	if s.spoolPath != "" {
		var err error
		spoolLines, err = s.readSpool()
		if err != nil {
			s.errors.Add(1)
			return false
		}
	}
	spoolTake := min(len(spoolLines), s.cfg.BatchSize)
	batch := make([][]byte, 0, s.cfg.BatchSize)
	batch = append(batch, spoolLines[:spoolTake]...)
	remaining := s.cfg.BatchSize - spoolTake

	s.pendingMu.Lock()
	pendingTake := min(len(s.pending), remaining)
	batch = append(batch, s.pending[:pendingTake]...)
	remaining -= pendingTake
	if pendingTake > 0 {
		s.pending = append([][]byte(nil), s.pending[pendingTake:]...)
	}
	s.pendingMu.Unlock()

	var newLines [][]byte
	for len(newLines) < remaining {
		select {
		case line := <-s.queue:
			newLines = append(newLines, line)
		default:
			goto queueDrained
		}
	}
queueDrained:
	batch = append(batch, newLines...)
	if len(batch) == 0 {
		return true
	}

	if err := s.deliver(ctx, batch); err != nil {
		s.errors.Add(1)
		if s.spoolPath != "" && len(newLines) > 0 {
			spooled, _ := s.appendSpool(newLines)
			s.spooled.Add(uint64(spooled))
			s.dropped.Add(uint64(len(newLines) - spooled))
		} else if s.spoolPath == "" && len(batch) > 0 {
			// Memory-only retry: keep failed lines for the next attempt.
			s.pendingMu.Lock()
			s.pending = append(batch, s.pending...)
			if extra := len(s.pending) - s.cfg.QueueSize; extra > 0 {
				s.pending = s.pending[:s.cfg.QueueSize]
				s.dropped.Add(uint64(extra))
			}
			s.pendingMu.Unlock()
		}
		return false
	}
	s.delivered.Add(uint64(len(batch)))
	if spoolTake > 0 {
		if err := s.consumeSpool(spoolTake); err != nil {
			s.errors.Add(1)
			return false
		}
	}
	return true
}

func (s *AlertSink) readSpool() ([][]byte, error) {
	s.spoolMu.Lock()
	defer s.spoolMu.Unlock()
	data, err := os.ReadFile(s.spoolPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var lines [][]byte
	for _, raw := range bytes.Split(data, []byte("\n")) {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		lines = append(lines, append([]byte(nil), raw...))
	}
	return lines, nil
}

// appendSpool appends lines to spool.ndjson without exceeding SpoolMaxBytes.
// It returns the number of lines actually written (may be less than len(lines)
// or zero if the cap is reached).
func (s *AlertSink) appendSpool(lines [][]byte) (int, error) {
	if s.spoolPath == "" || len(lines) == 0 {
		return 0, nil
	}
	s.spoolMu.Lock()
	defer s.spoolMu.Unlock()
	fi, err := os.Stat(s.spoolPath)
	var size int64
	if err == nil {
		size = fi.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	f, err := os.OpenFile(s.spoolPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	written := 0
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		need := int64(len(trimmed)) + 1 // newline
		if size+need > s.cfg.SpoolMaxBytes {
			break
		}
		if _, err := f.Write(append(append([]byte(nil), trimmed...), '\n')); err != nil {
			return written, err
		}
		size += need
		written++
	}
	return written, nil
}

// consumeSpool removes the first n lines from spool.ndjson, preserving any
// lines appended concurrently.
func (s *AlertSink) consumeSpool(n int) error {
	s.spoolMu.Lock()
	defer s.spoolMu.Unlock()
	data, err := os.ReadFile(s.spoolPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var rest [][]byte
	seen := 0
	for _, raw := range bytes.Split(data, []byte("\n")) {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		if seen < n {
			seen++
			continue
		}
		rest = append(rest, append([]byte(nil), raw...))
	}
	var buf bytes.Buffer
	for _, line := range rest {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return os.WriteFile(s.spoolPath, buf.Bytes(), 0o644)
}

// ReloadTLS reloads the configured CA bundle and mTLS client certificate/key
// from disk and swaps in a fresh HTTP transport so rotated credentials take
// effect immediately without restarting the process. When an explicit
// HTTPClient was injected, ReloadTLS is a no-op.
func (s *AlertSink) ReloadTLS() error {
	if s.customClient {
		return nil
	}
	next, err := buildSinkHTTPClient(s.cfg)
	if err != nil {
		return err
	}
	s.clientMu.Lock()
	prev := s.client
	s.client = next
	s.clientMu.Unlock()
	if prev != nil {
		prev.CloseIdleConnections()
	}
	return nil
}

func (s *AlertSink) httpClient() *http.Client {
	s.clientMu.RLock()
	cl := s.client
	s.clientMu.RUnlock()
	return cl
}

func (s *AlertSink) deliver(ctx context.Context, batch [][]byte) error {
	endpoint := s.cfg.URL
	var contentType string
	var payload []byte

	switch s.cfg.Format {
	case "webhook":
		contentType = "application/x-ndjson"
		payload = buildNDJSON(batch)
	case "elastic-bulk":
		contentType = "application/x-ndjson"
		endpoint = elasticBulkEndpoint(s.cfg.URL)
		payload = buildElasticBulk(batch, s.cfg.IndexName)
	case "otlp":
		contentType = "application/json"
		var err error
		payload, err = buildOTLP(batch)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("sysmeta: unsupported format %q", s.cfg.Format)
	}

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if s.cfg.AuthHeader != "" {
		req.Header.Set("Authorization", s.cfg.AuthHeader)
	}
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("sysmeta: alert sink returned status %d", resp.StatusCode)
	}
	return nil
}

func buildNDJSON(batch [][]byte) []byte {
	var buf bytes.Buffer
	for _, line := range batch {
		buf.Write(bytes.TrimSpace(line))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func elasticBulkEndpoint(url string) string {
	trimmed := strings.TrimRight(url, "/")
	if strings.HasSuffix(trimmed, "/_bulk") {
		return trimmed
	}
	return trimmed + "/_bulk"
}

func buildElasticBulk(batch [][]byte, index string) []byte {
	header, _ := json.Marshal(map[string]any{"index": map[string]string{"_index": index}})
	var buf bytes.Buffer
	for _, line := range batch {
		buf.Write(header)
		buf.WriteByte('\n')
		buf.Write(bytes.TrimSpace(line))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func buildOTLP(batch [][]byte) ([]byte, error) {
	records := make([]map[string]any, 0, len(batch))
	for _, line := range batch {
		records = append(records, map[string]any{
			"body": map[string]string{"stringValue": string(bytes.TrimSpace(line))},
		})
	}
	envelope := map[string]any{
		"resourceLogs": []map[string]any{{
			"resource": map[string]any{
				"attributes": []map[string]any{{
					"key":   "service.name",
					"value": map[string]string{"stringValue": "syn4ps3-sys"},
				}},
			},
			"scopeLogs": []map[string]any{{
				"scope":      map[string]string{"name": "syn4ps3"},
				"logRecords": records,
			}},
		}},
	}
	return json.Marshal(envelope)
}

func sleepCtx(ctx context.Context, stop <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-stop:
		return false
	case <-t.C:
		return true
	}
}
