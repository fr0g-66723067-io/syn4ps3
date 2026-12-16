package sysmeta

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultK8sPollInterval = 15 * time.Second
	saTokenPath            = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	saCAPath               = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// Kubernetes pod annotation keys for per-cgroup policy reconciliation.
const (
	AnnotationModelSlot     = "syn4ps3.66723067.io/model-slot"
	AnnotationEnforce       = "syn4ps3.66723067.io/enforce"
	AnnotationConfThreshold = "syn4ps3.66723067.io/conf-threshold"
	AnnotationPolicyMask    = "syn4ps3.66723067.io/policy-mask"
)

// PodPolicyAnnotation holds the parsed per-pod policy annotations applied to
// every cgroup belonging to the pod.
type PodPolicyAnnotation struct {
	HasModelSlot     bool   `json:"has_model_slot,omitempty"`
	ModelSlot        uint8  `json:"model_slot,omitempty"`
	Enforce          string `json:"enforce,omitempty"`
	HasConfThreshold bool   `json:"has_conf_threshold,omitempty"`
	ConfThreshold    uint8  `json:"conf_threshold,omitempty"`
	HasPolicyMask    bool   `json:"has_policy_mask,omitempty"`
	PolicyMask       uint32 `json:"policy_mask,omitempty"`
}

// IsZero reports whether no policy annotation was populated.
func (p PodPolicyAnnotation) IsZero() bool {
	return !p.HasModelSlot && p.Enforce == "" && !p.HasConfThreshold && !p.HasPolicyMask
}

// ParsePodPolicyAnnotations parses the syn4ps3 policy annotations from a pod's
// annotation map. Invalid or out-of-range values are ignored, and ok reports
// whether at least one valid annotation was present.
func ParsePodPolicyAnnotations(annotations map[string]string) (PodPolicyAnnotation, bool) {
	var p PodPolicyAnnotation
	valid := false
	if raw, ok := annotations[AnnotationModelSlot]; ok {
		if v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 8); err == nil && v <= 3 {
			p.HasModelSlot = true
			p.ModelSlot = uint8(v)
			valid = true
		}
	}
	if raw, ok := annotations[AnnotationEnforce]; ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "audit", "lsm", "signal-stop", "signal-kill":
			p.Enforce = strings.ToLower(strings.TrimSpace(raw))
			valid = true
		}
	}
	if raw, ok := annotations[AnnotationConfThreshold]; ok {
		if v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 8); err == nil {
			p.HasConfThreshold = true
			p.ConfThreshold = uint8(v)
			valid = true
		}
	}
	if raw, ok := annotations[AnnotationPolicyMask]; ok {
		if v, err := strconv.ParseUint(strings.TrimSpace(raw), 0, 32); err == nil {
			p.HasPolicyMask = true
			p.PolicyMask = uint32(v)
			valid = true
		}
	}
	return p, valid
}

// PodCgroupPolicyUpdate is the desired policy for one cgroup derived from its
// owning pod's annotations.
type PodCgroupPolicyUpdate struct {
	CgroupID  uint64
	Namespace string
	PodName   string
	PodUID    string
	Policy    PodPolicyAnnotation
}

// K8sPodWatcherConfig configures a live in-cluster Kubernetes pod watcher.
type K8sPodWatcherConfig struct {
	APIServer    string
	Token        string
	CACertPEM    []byte
	NodeName     string
	PollInterval time.Duration
	HTTPClient   *http.Client
	Resolver     *Resolver
	OnPolicySync func(active map[uint64]PodCgroupPolicyUpdate)
}

// K8sPodWatcher polls the Kubernetes API server for node-local pods and feeds
// their metadata into a Resolver.
type K8sPodWatcher struct {
	apiServer    string
	token        string
	nodeName     string
	pollInterval time.Duration
	client       *http.Client
	resolver     *Resolver
	onPolicySync func(active map[uint64]PodCgroupPolicyUpdate)
}

// NewK8sPodWatcher creates a watcher from explicit configuration.
func NewK8sPodWatcher(cfg K8sPodWatcherConfig) (*K8sPodWatcher, error) {
	if strings.TrimSpace(cfg.APIServer) == "" {
		return nil, errors.New("sysmeta: k8s watcher requires APIServer")
	}
	if cfg.Resolver == nil {
		return nil, errors.New("sysmeta: k8s watcher requires Resolver")
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = defaultK8sPollInterval
	}
	client := cfg.HTTPClient
	if client == nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if len(cfg.CACertPEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
				return nil, errors.New("sysmeta: k8s watcher invalid CACertPEM")
			}
			tlsCfg.RootCAs = pool
		}
		client = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}
	return &K8sPodWatcher{
		apiServer:    strings.TrimRight(cfg.APIServer, "/"),
		token:        cfg.Token,
		nodeName:     cfg.NodeName,
		pollInterval: poll,
		client:       client,
		resolver:     cfg.Resolver,
		onPolicySync: cfg.OnPolicySync,
	}, nil
}

// NewInClusterK8sPodWatcher builds a watcher from the in-cluster service
// account environment and mounted credentials.
func NewInClusterK8sPodWatcher(resolver *Resolver, nodeName string, pollInterval time.Duration) (*K8sPodWatcher, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("sysmeta: KUBERNETES_SERVICE_HOST/PORT not set")
	}
	if nodeName == "" {
		nodeName = os.Getenv("NODE_NAME")
	}
	tokenBytes, err := os.ReadFile(saTokenPath)
	if err != nil {
		return nil, fmt.Errorf("sysmeta: read service account token: %w", err)
	}
	caPEM, err := os.ReadFile(saCAPath)
	if err != nil {
		return nil, fmt.Errorf("sysmeta: read service account CA: %w", err)
	}
	return NewK8sPodWatcher(K8sPodWatcherConfig{
		APIServer:    "https://" + net.JoinHostPort(host, port),
		Token:        strings.TrimSpace(string(tokenBytes)),
		CACertPEM:    caPEM,
		NodeName:     nodeName,
		PollInterval: pollInterval,
		Resolver:     resolver,
	})
}

// SetOnPolicySync registers a callback invoked after each SyncOnce with the
// active per-cgroup policy annotations. It must be called before Start.
func (w *K8sPodWatcher) SetOnPolicySync(fn func(active map[uint64]PodCgroupPolicyUpdate)) {
	w.onPolicySync = fn
}

type k8sPodList struct {
	Items []struct {
		Metadata struct {
			UID         string            `json:"uid"`
			Namespace   string            `json:"namespace"`
			Name        string            `json:"name"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			Containers []struct {
				Image string `json:"image"`
			} `json:"containers"`
		} `json:"spec"`
		Status struct {
			ContainerStatuses []struct {
				Image string `json:"image"`
			} `json:"containerStatuses"`
		} `json:"status"`
	} `json:"items"`
}

// SyncOnce fetches the current node pods and updates the resolver's pod
// metadata map. It returns the number of pods synced.
func (w *K8sPodWatcher) SyncOnce(ctx context.Context) (int, error) {
	endpoint := w.apiServer + "/api/v1/pods"
	if w.nodeName != "" {
		q := url.Values{}
		q.Set("fieldSelector", "spec.nodeName="+w.nodeName)
		endpoint += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	if w.token != "" {
		req.Header.Set("Authorization", "Bearer "+w.token)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("sysmeta: k8s pod list status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var list k8sPodList
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return 0, fmt.Errorf("sysmeta: decode k8s pod list: %w", err)
	}
	entries := make(map[string]PodMetaEntry, len(list.Items))
	for _, item := range list.Items {
		uid := normalizePodUID(item.Metadata.UID)
		if uid == "" {
			continue
		}
		image := ""
		if len(item.Status.ContainerStatuses) > 0 {
			image = item.Status.ContainerStatuses[0].Image
		}
		if image == "" && len(item.Spec.Containers) > 0 {
			image = item.Spec.Containers[0].Image
		}
		entry := PodMetaEntry{
			PodUID:    uid,
			Namespace: item.Metadata.Namespace,
			PodName:   item.Metadata.Name,
			Image:     image,
		}
		if policy, ok := ParsePodPolicyAnnotations(item.Metadata.Annotations); ok {
			entry.Policy = &policy
		}
		entries[uid] = entry
	}
	w.resolver.UpdatePodMeta(entries)
	if w.onPolicySync != nil {
		active := make(map[uint64]PodCgroupPolicyUpdate)
		for uid, entry := range entries {
			if entry.Policy == nil || entry.Policy.IsZero() {
				continue
			}
			for _, id := range w.resolver.CgroupIDsForPodUID(uid) {
				active[id] = PodCgroupPolicyUpdate{
					CgroupID:  id,
					Namespace: entry.Namespace,
					PodName:   entry.PodName,
					PodUID:    uid,
					Policy:    *entry.Policy,
				}
			}
		}
		w.onPolicySync(active)
	}
	return len(entries), nil
}

// Start runs an initial sync followed by periodic polling until ctx is done.
func (w *K8sPodWatcher) Start(ctx context.Context) {
	_, _ = w.SyncOnce(ctx)
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = w.SyncOnce(ctx)
		}
	}
}
