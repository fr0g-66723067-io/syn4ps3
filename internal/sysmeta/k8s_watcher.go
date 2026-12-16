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
	"strings"
	"time"
)

const (
	defaultK8sPollInterval = 15 * time.Second
	saTokenPath            = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	saCAPath               = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// K8sPodWatcherConfig configures a live in-cluster Kubernetes pod watcher.
type K8sPodWatcherConfig struct {
	APIServer    string
	Token        string
	CACertPEM    []byte
	NodeName     string
	PollInterval time.Duration
	HTTPClient   *http.Client
	Resolver     *Resolver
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

type k8sPodList struct {
	Items []struct {
		Metadata struct {
			UID       string `json:"uid"`
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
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
		entries[uid] = PodMetaEntry{
			PodUID:    uid,
			Namespace: item.Metadata.Namespace,
			PodName:   item.Metadata.Name,
			Image:     image,
		}
	}
	w.resolver.UpdatePodMeta(entries)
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
