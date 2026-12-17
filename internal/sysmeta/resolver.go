// Package sysmeta resolves kernel cgroup IDs into Kubernetes / container
// workload metadata (runtime, namespace, pod, container, systemd unit).
package sysmeta

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultCgroupRoot = "/sys/fs/cgroup"
	defaultRefreshTTL = 5 * time.Second
)

// WorkloadMeta describes the workload that owns a cgroup.
type WorkloadMeta struct {
	CgroupID    uint64               `json:"cgroup_id"`
	CgroupPath  string               `json:"cgroup_path,omitempty"`
	Runtime     string               `json:"runtime,omitempty"` // "containerd", "crio", "docker", "podman", "systemd", "host"
	Namespace   string               `json:"namespace,omitempty"`
	PodUID      string               `json:"pod_uid,omitempty"`
	PodName     string               `json:"pod_name,omitempty"`
	ContainerID string               `json:"container_id,omitempty"`
	Image       string               `json:"image,omitempty"`
	Unit        string               `json:"unit,omitempty"`
	Policy      *PodPolicyAnnotation `json:"policy,omitempty"`
}

// PodMetaEntry maps a pod UID to its Kubernetes namespace and name.
type PodMetaEntry struct {
	PodUID          string               `json:"pod_uid"`
	Namespace       string               `json:"namespace"`
	PodName         string               `json:"pod_name"`
	Image           string               `json:"image,omitempty"`
	ContainerImages map[string]string    `json:"container_images,omitempty"`
	Policy          *PodPolicyAnnotation `json:"policy,omitempty"`
}

func resolveContainerImage(entry PodMetaEntry, containerID string) string {
	if containerID != "" && len(entry.ContainerImages) > 0 {
		if img, ok := entry.ContainerImages[containerID]; ok && img != "" {
			return img
		}
		// Some runtimes/cgroup paths use a shortened or prefixed container ID.
		for cid, img := range entry.ContainerImages {
			if img == "" || cid == "" {
				continue
			}
			if strings.HasPrefix(cid, containerID) || strings.HasPrefix(containerID, cid) {
				return img
			}
		}
	}
	return entry.Image
}

// normalizePodUID converts systemd-escaped pod UIDs (underscores) to canonical
// hyphenated UUID form and trims any "pod" prefix.
func normalizePodUID(uid string) string {
	uid = strings.TrimPrefix(uid, "pod")
	uid = strings.ReplaceAll(uid, "_", "-")
	return uid
}

// ParseCgroupPath parses a cgroup v2 path (as seen relative to the cgroup
// root, or absolute) into workload metadata. It never touches the filesystem.
func ParseCgroupPath(cgPath string) WorkloadMeta {
	clean := strings.Trim(cgPath, "/")
	meta := WorkloadMeta{CgroupPath: cgPath}
	if clean == "" {
		meta.Runtime = "host"
		return meta
	}
	parts := strings.Split(clean, "/")
	last := parts[len(parts)-1]

	// Kubernetes systemd driver: .../kubepods[-qos].slice/[kubepods[-qos]-]pod<uid>.slice/<scope>
	if isSystemdKubePath(parts) {
		return parseSystemdKube(parts, meta)
	}

	// Kubernetes cgroupfs driver: .../kubepods[/qos]/pod<uid>/<cid>
	if parts[0] == "kubepods" || (len(parts) >= 2 && strings.HasPrefix(parts[0], "kubepods")) {
		if m, ok := parseCgroupfsKube(parts); ok {
			m.CgroupPath = cgPath
			return m
		}
	}

	// Standalone systemd scopes / cgroupfs containers.
	switch {
	case strings.HasPrefix(last, "cri-containerd-") && strings.HasSuffix(last, ".scope"):
		meta.Runtime = "containerd"
		meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(last, "cri-containerd-"), ".scope")
	case strings.HasPrefix(last, "containerd-") && strings.HasSuffix(last, ".scope"):
		meta.Runtime = "containerd"
		meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(last, "containerd-"), ".scope")
	case strings.HasPrefix(last, "crio-") && strings.HasSuffix(last, ".scope"):
		meta.Runtime = "crio"
		meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(last, "crio-"), ".scope")
	case strings.HasPrefix(last, "docker-") && strings.HasSuffix(last, ".scope"):
		meta.Runtime = "docker"
		meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(last, "docker-"), ".scope")
	case strings.HasPrefix(last, "libpod-") && strings.HasSuffix(last, ".scope"):
		meta.Runtime = "podman"
		meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(last, "libpod-"), ".scope")
	case len(parts) >= 2 && parts[0] == "docker":
		meta.Runtime = "docker"
		meta.ContainerID = last
	case len(parts) >= 2 && (parts[0] == "libpod" || parts[0] == "machine.slice"):
		meta.Runtime = "podman"
		meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(last, "libpod-"), ".scope")
	case strings.HasSuffix(last, ".service"):
		meta.Runtime = "systemd"
		meta.Unit = last
	default:
		meta.Runtime = "host"
	}
	return meta
}

func isSystemdKubePath(parts []string) bool {
	for _, p := range parts {
		if p == "kubepods.slice" || strings.HasPrefix(p, "kubepods-") && strings.HasSuffix(p, ".slice") {
			return true
		}
	}
	return false
}

func parseSystemdKube(parts []string, meta WorkloadMeta) WorkloadMeta {
	// Find the pod slice and the container scope after it.
	var podSeg, scopeSeg string
	for _, p := range parts {
		if strings.HasSuffix(p, ".slice") && strings.Contains(p, "-pod") {
			podSeg = p
		}
	}
	if podSeg != "" {
		idx := strings.LastIndex(podSeg, "pod")
		uid := strings.TrimSuffix(podSeg[idx+len("pod"):], ".slice")
		meta.PodUID = normalizePodUID(uid)
		// The container scope is the last segment after the pod slice.
		for i, p := range parts {
			if p == podSeg && i+1 < len(parts) {
				scopeSeg = parts[len(parts)-1]
				if scopeSeg == podSeg {
					scopeSeg = ""
				}
			}
		}
	} else if len(parts) > 0 {
		scopeSeg = parts[len(parts)-1]
	}

	if scopeSeg != "" {
		switch {
		case strings.HasPrefix(scopeSeg, "cri-containerd-") && strings.HasSuffix(scopeSeg, ".scope"):
			meta.Runtime = "containerd"
			meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(scopeSeg, "cri-containerd-"), ".scope")
		case strings.HasPrefix(scopeSeg, "containerd-") && strings.HasSuffix(scopeSeg, ".scope"):
			meta.Runtime = "containerd"
			meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(scopeSeg, "containerd-"), ".scope")
		case strings.HasPrefix(scopeSeg, "crio-") && strings.HasSuffix(scopeSeg, ".scope"):
			meta.Runtime = "crio"
			meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(scopeSeg, "crio-"), ".scope")
		case strings.HasPrefix(scopeSeg, "docker-") && strings.HasSuffix(scopeSeg, ".scope"):
			meta.Runtime = "docker"
			meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(scopeSeg, "docker-"), ".scope")
		case strings.HasPrefix(scopeSeg, "libpod-") && strings.HasSuffix(scopeSeg, ".scope"):
			meta.Runtime = "podman"
			meta.ContainerID = strings.TrimSuffix(strings.TrimPrefix(scopeSeg, "libpod-"), ".scope")
		}
	}
	return meta
}

func parseCgroupfsKube(parts []string) (WorkloadMeta, bool) {
	// Accept optional leading /kubepods followed by optional qos segment.
	rest := parts[1:]
	if len(rest) > 0 {
		switch rest[0] {
		case "burstable", "besteffort", "guaranteed":
			rest = rest[1:]
		}
	}
	if len(rest) > 0 && strings.HasPrefix(rest[0], "pod") {
		var meta WorkloadMeta
		meta.PodUID = normalizePodUID(rest[0])
		if len(rest) > 1 {
			meta.ContainerID = rest[1]
		}
		return meta, true
	}
	return WorkloadMeta{}, false
}

// LoadPodMetaFile loads pod metadata from a JSON file that is either an array
// of PodMetaEntry objects or an object keyed by pod UID.
func LoadPodMetaFile(path string) (map[string]PodMetaEntry, error) {
	if path == "" {
		return map[string]PodMetaEntry{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	entries := map[string]PodMetaEntry{}
	if trimmed == "" {
		return entries, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []PodMetaEntry
		if err := json.Unmarshal(data, &arr); err != nil {
			return nil, err
		}
		for _, e := range arr {
			key := normalizePodUID(e.PodUID)
			if key == "" {
				continue
			}
			e.PodUID = key
			entries[key] = e
		}
		return entries, nil
	}
	var byUID map[string]PodMetaEntry
	if err := json.Unmarshal(data, &byUID); err != nil {
		return nil, err
	}
	for k, e := range byUID {
		key := normalizePodUID(k)
		if key == "" {
			key = normalizePodUID(e.PodUID)
		}
		if key == "" {
			continue
		}
		e.PodUID = key
		entries[key] = e
	}
	return entries, nil
}

// Resolver maps cgroup IDs to workload metadata using a rate-limited walk of
// the cgroup filesystem and an optional pod metadata file.
type Resolver struct {
	cgroupRoot string
	podMeta    map[string]PodMetaEntry
	refreshTTL time.Duration

	mu          sync.RWMutex
	cache       map[uint64]WorkloadMeta
	lastRefresh time.Time
}

// NewResolver creates a Resolver. Empty cgroupRoot defaults to
// /sys/fs/cgroup; a non-positive refreshTTL defaults to 5s.
func NewResolver(cgroupRoot string, podMetaPath string, refreshTTL time.Duration) *Resolver {
	if cgroupRoot == "" {
		cgroupRoot = defaultCgroupRoot
	}
	if refreshTTL <= 0 {
		refreshTTL = defaultRefreshTTL
	}
	pm, _ := LoadPodMetaFile(podMetaPath)
	if pm == nil {
		pm = map[string]PodMetaEntry{}
	}
	return &Resolver{
		cgroupRoot: cgroupRoot,
		podMeta:    pm,
		refreshTTL: refreshTTL,
		cache:      make(map[uint64]WorkloadMeta),
	}
}

// Resolve returns metadata for the given cgroup ID (directory inode). On a
// cache miss it re-walks the cgroup root at most once per refreshTTL.
func (r *Resolver) Resolve(cgroupID uint64) (WorkloadMeta, bool) {
	r.mu.RLock()
	meta, ok := r.cache[cgroupID]
	last := r.lastRefresh
	r.mu.RUnlock()
	if ok {
		return meta, true
	}
	if time.Since(last) < r.refreshTTL && !last.IsZero() {
		return WorkloadMeta{}, false
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if meta, ok := r.cache[cgroupID]; ok {
		return meta, true
	}
	if !r.lastRefresh.IsZero() && time.Since(r.lastRefresh) < r.refreshTTL {
		return WorkloadMeta{}, false
	}
	r.refreshLocked()
	meta, ok = r.cache[cgroupID]
	return meta, ok
}

func (r *Resolver) refreshLocked() {
	r.lastRefresh = time.Now()
	cache := make(map[uint64]WorkloadMeta)
	root := r.cgroupRoot
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		ino, ok := fileInode(fi)
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		cgPath := "/"
		if rel != "." {
			cgPath = "/" + filepath.ToSlash(rel)
		}
		meta := ParseCgroupPath(cgPath)
		meta.CgroupID = ino
		meta = r.enrich(meta)
		cache[ino] = meta
		return nil
	})
	r.cache = cache
}

func (r *Resolver) enrich(meta WorkloadMeta) WorkloadMeta {
	if meta.PodUID == "" || len(r.podMeta) == 0 {
		return meta
	}
	key := normalizePodUID(meta.PodUID)
	meta.PodUID = key
	if entry, ok := r.podMeta[key]; ok {
		if meta.Namespace == "" {
			meta.Namespace = entry.Namespace
		}
		if meta.PodName == "" {
			meta.PodName = entry.PodName
		}
		if img := resolveContainerImage(entry, meta.ContainerID); img != "" {
			meta.Image = img
		}
		meta.Policy = entry.Policy
	}
	return meta
}

// UpdatePodMeta atomically replaces the in-memory pod metadata map and
// enriches any already-cached WorkloadMeta entries matching a normalized
// PodUID (Namespace, PodName, Image).
func (r *Resolver) UpdatePodMeta(entries map[string]PodMetaEntry) {
	normalized := make(map[string]PodMetaEntry, len(entries))
	for k, e := range entries {
		key := normalizePodUID(k)
		if key == "" {
			key = normalizePodUID(e.PodUID)
		}
		if key == "" {
			continue
		}
		e.PodUID = key
		normalized[key] = e
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.podMeta = normalized
	for id, meta := range r.cache {
		if meta.PodUID == "" {
			continue
		}
		key := normalizePodUID(meta.PodUID)
		meta.PodUID = key
		entry, ok := normalized[key]
		if !ok {
			continue
		}
		if entry.Namespace != "" {
			meta.Namespace = entry.Namespace
		}
		if entry.PodName != "" {
			meta.PodName = entry.PodName
		}
		if img := resolveContainerImage(entry, meta.ContainerID); img != "" {
			meta.Image = img
		}
		meta.Policy = entry.Policy
		r.cache[id] = meta
	}
}

// CgroupIDsForPodUID returns all known cgroup IDs sorted ascending whose
// normalized PodUID matches the given pod UID. It refreshes the cgroup table
// if the cached walk is stale.
func (r *Resolver) CgroupIDsForPodUID(podUID string) []uint64 {
	key := normalizePodUID(podUID)
	if key == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastRefresh.IsZero() || time.Since(r.lastRefresh) >= r.refreshTTL {
		r.refreshLocked()
	}
	var ids []uint64
	for id, meta := range r.cache {
		if meta.PodUID != "" && normalizePodUID(meta.PodUID) == key {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// LookupByNamespace returns all known cgroup IDs belonging to the namespace.
func (r *Resolver) LookupByNamespace(ns string) []uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var ids []uint64
	for id, meta := range r.cache {
		if meta.Namespace == ns && meta.ContainerID != "" {
			ids = append(ids, id)
		}
	}
	return ids
}
