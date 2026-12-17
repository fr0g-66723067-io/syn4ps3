package sysmeta

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	// AutopilotStateSoaking means the cgroup is being observed in audit mode.
	AutopilotStateSoaking = "soaking"
	// AutopilotStatePromoted means the cgroup has been promoted to LSM enforcement.
	AutopilotStatePromoted = "promoted"
	// AutopilotStateReverted means enforcement was reverted back to audit mode.
	AutopilotStateReverted = "reverted"

	defaultSoakWindow         = 24 * time.Hour
	defaultMaxDenySpike       = uint64(5)
	defaultMaxAllowedBinaries = 32
)

// AutopilotInodeRef identifies an observed benign executable by kernel
// (dev, ino) pair (resolved directly via /proc/<pid>/exe stat so container
// mount namespaces work without host path lookup) plus its display path.
type AutopilotInodeRef struct {
	Dev  uint64
	Ino  uint64
	Path string
}

// AutopilotConfig configures staged audit-to-LSM promotion.
type AutopilotConfig struct {
	SoakWindow                  time.Duration
	MaxDenySpike                uint64
	MaxAllowedBinariesPerCgroup int
	// PerCgroupDenies switches revert accounting from the node-global
	// currentLSMDeny argument to per-cgroup counters updated via RecordLSMDeny.
	// This isolates revert blast radius so a deny spike in one pod does not
	// revert other promoted cgroups on the node.
	PerCgroupDenies bool
	// StatePath is an optional JSON file path where autopilot state (soak
	// timers, observed binaries/inodes, promoted/reverted states) is persisted
	// across daemon restarts.
	StatePath string
	// IsManagedCgroup, when non-nil, reports whether a cgroup is currently
	// owned by an external controller (such as Kubernetes GitOps pod
	// annotations). Managed cgroups are skipped by autopilot promotions and
	// reversions so explicit GitOps policy takes precedence.
	IsManagedCgroup func(cgroupID uint64) bool
	OnPromote       func(cgroupID uint64, binaries []string) error
	// OnPromoteInodes, when set, is invoked instead of OnPromote with the
	// observed (dev, ino) references sorted by (Dev, Ino).
	OnPromoteInodes func(cgroupID uint64, binaries []string, inodes []AutopilotInodeRef) error
	OnRevert        func(cgroupID uint64, denyDelta uint64) error
}

// AutopilotCgroupStatus is a snapshot of one cgroup's promotion state.
type AutopilotCgroupStatus struct {
	CgroupID         uint64
	State            string
	FirstSeen        time.Time
	PromotedAt       time.Time
	AlertsDuringSoak uint64
	DenyBaseline     uint64
	LSMDenies        uint64
	ObservedBinaries int
}

type autopilotCgroup struct {
	status   AutopilotCgroupStatus
	binaries map[string]struct{}
	inodes   map[[2]uint64]string
}

type autopilotPersistedCgroup struct {
	Status   AutopilotCgroupStatus `json:"status"`
	Binaries []string              `json:"binaries,omitempty"`
	Inodes   []AutopilotInodeRef   `json:"inodes,omitempty"`
}

type autopilotPersistedState struct {
	Version    int                        `json:"version"`
	SavedAt    time.Time                  `json:"saved_at"`
	Promotions uint64                     `json:"promotions"`
	Reversions uint64                     `json:"reversions"`
	Cgroups    []autopilotPersistedCgroup `json:"cgroups"`
}

// Autopilot is a mutex-safe staged audit-to-LSM promotion controller.
type Autopilot struct {
	cfg AutopilotConfig

	tickMu sync.Mutex

	mu         sync.Mutex
	cgroups    map[uint64]*autopilotCgroup
	promotions uint64
	reversions uint64
}

// NewAutopilot creates an Autopilot with defaults applied.
func NewAutopilot(cfg AutopilotConfig) *Autopilot {
	if cfg.SoakWindow <= 0 {
		cfg.SoakWindow = defaultSoakWindow
	}
	if cfg.MaxDenySpike == 0 {
		cfg.MaxDenySpike = defaultMaxDenySpike
	}
	if cfg.MaxAllowedBinariesPerCgroup <= 0 {
		cfg.MaxAllowedBinariesPerCgroup = defaultMaxAllowedBinaries
	}
	return &Autopilot{
		cfg:     cfg,
		cgroups: make(map[uint64]*autopilotCgroup),
	}
}

// Observe records one audit/classification observation for a cgroup.
func (a *Autopilot) Observe(cgroupID uint64, predClass uint8, conf uint8, confThreshold uint8, exePath string, now time.Time) {
	a.ObserveWithInode(cgroupID, predClass, conf, confThreshold, exePath, 0, 0, now)
}

// ObserveWithInode records one observation along with the executable's kernel
// (dev, ino) identity. A zero ino falls back to path-only tracking.
func (a *Autopilot) ObserveWithInode(cgroupID uint64, predClass uint8, conf uint8, confThreshold uint8, exePath string, dev uint64, ino uint64, now time.Time) {
	if cgroupID == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	cg, ok := a.cgroups[cgroupID]
	if !ok {
		cg = &autopilotCgroup{
			status: AutopilotCgroupStatus{
				CgroupID:  cgroupID,
				State:     AutopilotStateSoaking,
				FirstSeen: now,
			},
			binaries: make(map[string]struct{}),
			inodes:   make(map[[2]uint64]string),
		}
		a.cgroups[cgroupID] = cg
	}

	if predClass == 0 && exePath != "" {
		if _, exists := cg.binaries[exePath]; !exists {
			if len(cg.binaries) < a.cfg.MaxAllowedBinariesPerCgroup {
				cg.binaries[exePath] = struct{}{}
			}
		}
	}
	if predClass == 0 && ino != 0 {
		key := [2]uint64{dev, ino}
		if _, exists := cg.inodes[key]; !exists {
			if len(cg.inodes) < a.cfg.MaxAllowedBinariesPerCgroup {
				cg.inodes[key] = exePath
			}
		}
	}

	if cg.status.State == AutopilotStateSoaking && predClass != 0 && conf >= confThreshold {
		cg.status.AlertsDuringSoak++
		cg.status.FirstSeen = now
	}
}

// RecordLSMDeny increments the per-cgroup LSM deny counter for cgroupID.
// Used when AutopilotConfig.PerCgroupDenies is true so revert thresholds are
// isolated per cgroup.
func (a *Autopilot) RecordLSMDeny(cgroupID uint64) {
	if cgroupID == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if cg, ok := a.cgroups[cgroupID]; ok {
		cg.status.LSMDenies++
	}
}

func (a *Autopilot) isManaged(cgroupID uint64) bool {
	if a.cfg.IsManagedCgroup == nil {
		return false
	}
	return a.cfg.IsManagedCgroup(cgroupID)
}

func sortedCgroupArtifacts(cg *autopilotCgroup) ([]string, []AutopilotInodeRef) {
	binaries := make([]string, 0, len(cg.binaries))
	for b := range cg.binaries {
		binaries = append(binaries, b)
	}
	sort.Strings(binaries)
	inodes := make([]AutopilotInodeRef, 0, len(cg.inodes))
	for key, path := range cg.inodes {
		inodes = append(inodes, AutopilotInodeRef{Dev: key[0], Ino: key[1], Path: path})
	}
	sort.Slice(inodes, func(i, j int) bool {
		if inodes[i].Dev != inodes[j].Dev {
			return inodes[i].Dev < inodes[j].Dev
		}
		return inodes[i].Ino < inodes[j].Ino
	})
	return binaries, inodes
}

// LoadState restores persisted autopilot cgroup state from cfg.StatePath.
// Missing state files are not an error (returns nil).
func (a *Autopilot) LoadState() error {
	if a.cfg.StatePath == "" {
		return nil
	}
	raw, err := os.ReadFile(a.cfg.StatePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read autopilot state %s: %w", a.cfg.StatePath, err)
	}
	var st autopilotPersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("decode autopilot state %s: %w", a.cfg.StatePath, err)
	}
	if st.Version != 1 {
		return fmt.Errorf("unsupported autopilot state version %d", st.Version)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.promotions = st.Promotions
	a.reversions = st.Reversions
	a.cgroups = make(map[uint64]*autopilotCgroup, len(st.Cgroups))
	for _, entry := range st.Cgroups {
		id := entry.Status.CgroupID
		if id == 0 {
			continue
		}
		switch entry.Status.State {
		case AutopilotStateSoaking, AutopilotStatePromoted, AutopilotStateReverted:
		default:
			continue
		}
		bins := make(map[string]struct{}, len(entry.Binaries))
		for _, b := range entry.Binaries {
			if b != "" && len(bins) < a.cfg.MaxAllowedBinariesPerCgroup {
				bins[b] = struct{}{}
			}
		}
		inodes := make(map[[2]uint64]string, len(entry.Inodes))
		for _, ref := range entry.Inodes {
			if ref.Ino != 0 && len(inodes) < a.cfg.MaxAllowedBinariesPerCgroup {
				inodes[[2]uint64{ref.Dev, ref.Ino}] = ref.Path
			}
		}
		a.cgroups[id] = &autopilotCgroup{
			status:   entry.Status,
			binaries: bins,
			inodes:   inodes,
		}
	}
	return nil
}

// SaveState atomically persists the current autopilot state to cfg.StatePath.
// If cfg.StatePath is empty it is a no-op.
func (a *Autopilot) SaveState() error {
	if a.cfg.StatePath == "" {
		return nil
	}
	a.mu.Lock()
	ids := make([]uint64, 0, len(a.cgroups))
	for id := range a.cgroups {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	st := autopilotPersistedState{
		Version:    1,
		SavedAt:    time.Now().UTC(),
		Promotions: a.promotions,
		Reversions: a.reversions,
		Cgroups:    make([]autopilotPersistedCgroup, 0, len(ids)),
	}
	for _, id := range ids {
		cg := a.cgroups[id]
		bins, inodes := sortedCgroupArtifacts(cg)
		s := cg.status
		s.ObservedBinaries = len(bins)
		if len(inodes) > s.ObservedBinaries {
			s.ObservedBinaries = len(inodes)
		}
		st.Cgroups = append(st.Cgroups, autopilotPersistedCgroup{
			Status:   s,
			Binaries: bins,
			Inodes:   inodes,
		})
	}
	a.mu.Unlock()

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode autopilot state: %w", err)
	}
	if dir := filepath.Dir(a.cfg.StatePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir autopilot state dir: %w", err)
		}
	}
	tmp := a.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write autopilot state tmp: %w", err)
	}
	if err := os.Rename(tmp, a.cfg.StatePath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename autopilot state: %w", err)
	}
	return nil
}

// ReapplyPromoted re-invokes the promotion callback for every cgroup already
// in AutopilotStatePromoted (typically right after LoadState on daemon startup)
// without incrementing the Promotions counter. Managed cgroups are skipped.
func (a *Autopilot) ReapplyPromoted() (reapplied []uint64, errs []error) {
	a.tickMu.Lock()
	defer a.tickMu.Unlock()

	type item struct {
		id       uint64
		binaries []string
		inodes   []AutopilotInodeRef
	}
	var items []item

	a.mu.Lock()
	ids := make([]uint64, 0, len(a.cgroups))
	for id := range a.cgroups {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		cg := a.cgroups[id]
		if cg.status.State != AutopilotStatePromoted {
			continue
		}
		bins, inodes := sortedCgroupArtifacts(cg)
		items = append(items, item{id: id, binaries: bins, inodes: inodes})
	}
	a.mu.Unlock()

	for _, it := range items {
		if a.isManaged(it.id) {
			continue
		}
		var err error
		if a.cfg.OnPromoteInodes != nil {
			err = a.cfg.OnPromoteInodes(it.id, it.binaries, it.inodes)
		} else if a.cfg.OnPromote != nil {
			err = a.cfg.OnPromote(it.id, it.binaries)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("reapply promoted cgroup %d: %w", it.id, err))
			continue
		}
		reapplied = append(reapplied, it.id)
	}
	return reapplied, errs
}

// Tick evaluates promotion and revert transitions at time now given the
// current LSM deny counter.
func (a *Autopilot) Tick(now time.Time, currentLSMDeny uint64) (promoted []uint64, reverted []uint64) {
	// Serialize concurrent Tick calls so two ticks cannot double-invoke
	// callbacks for the same transition, while Observe/Stats/Status remain
	// fully unblocked while callbacks run.
	a.tickMu.Lock()
	defer a.tickMu.Unlock()

	type promoteCandidate struct {
		id       uint64
		binaries []string
		inodes   []AutopilotInodeRef
	}
	type revertCandidate struct {
		id    uint64
		delta uint64
	}

	var toPromote []promoteCandidate
	var toRevert []revertCandidate

	a.mu.Lock()
	ids := make([]uint64, 0, len(a.cgroups))
	for id := range a.cgroups {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	for _, id := range ids {
		cg := a.cgroups[id]
		switch cg.status.State {
		case AutopilotStateSoaking:
			if cg.status.AlertsDuringSoak != 0 {
				continue
			}
			if now.Sub(cg.status.FirstSeen) < a.cfg.SoakWindow {
				continue
			}
			binaries, inodes := sortedCgroupArtifacts(cg)
			cg.status.ObservedBinaries = len(binaries)
			if len(inodes) > cg.status.ObservedBinaries {
				cg.status.ObservedBinaries = len(inodes)
			}
			toPromote = append(toPromote, promoteCandidate{id: id, binaries: binaries, inodes: inodes})

		case AutopilotStatePromoted:
			denyNow := currentLSMDeny
			if a.cfg.PerCgroupDenies {
				denyNow = cg.status.LSMDenies
			}
			if denyNow < cg.status.DenyBaseline {
				continue
			}
			delta := denyNow - cg.status.DenyBaseline
			if delta <= a.cfg.MaxDenySpike {
				continue
			}
			toRevert = append(toRevert, revertCandidate{id: id, delta: delta})

		case AutopilotStateReverted:
			// Never auto-re-promote reverted cgroups to prevent flapping.
		}
	}
	a.mu.Unlock()

	// Invoke callbacks outside a.mu so callbacks can safely call back into
	// Stats/Status/Observe and slow BPF syscalls do not stall observations.
	var promotedOK []promoteCandidate
	var revertedOK []revertCandidate
	for _, c := range toPromote {
		if a.isManaged(c.id) {
			continue
		}
		if a.cfg.OnPromoteInodes != nil {
			if err := a.cfg.OnPromoteInodes(c.id, c.binaries, c.inodes); err != nil {
				continue
			}
		} else if a.cfg.OnPromote != nil {
			if err := a.cfg.OnPromote(c.id, c.binaries); err != nil {
				continue
			}
		}
		promotedOK = append(promotedOK, c)
	}
	for _, c := range toRevert {
		if a.isManaged(c.id) {
			continue
		}
		if a.cfg.OnRevert != nil {
			if err := a.cfg.OnRevert(c.id, c.delta); err != nil {
				continue
			}
		}
		revertedOK = append(revertedOK, c)
	}

	// Commit successful transitions, re-checking state in case it changed.
	a.mu.Lock()
	for _, c := range promotedOK {
		cg, ok := a.cgroups[c.id]
		if !ok || cg.status.State != AutopilotStateSoaking {
			continue
		}
		cg.status.State = AutopilotStatePromoted
		cg.status.PromotedAt = now
		if a.cfg.PerCgroupDenies {
			cg.status.DenyBaseline = cg.status.LSMDenies
		} else {
			cg.status.DenyBaseline = currentLSMDeny
		}
		a.promotions++
		promoted = append(promoted, c.id)
	}
	for _, c := range revertedOK {
		cg, ok := a.cgroups[c.id]
		if !ok || cg.status.State != AutopilotStatePromoted {
			continue
		}
		cg.status.State = AutopilotStateReverted
		a.reversions++
		reverted = append(reverted, c.id)
	}
	a.mu.Unlock()

	if a.cfg.StatePath != "" && (len(promoted) > 0 || len(reverted) > 0) {
		_ = a.SaveState()
	}

	return promoted, reverted
}

// Status returns a snapshot of all tracked cgroups ordered by CgroupID.
func (a *Autopilot) Status() []AutopilotCgroupStatus {
	a.mu.Lock()
	defer a.mu.Unlock()

	ids := make([]uint64, 0, len(a.cgroups))
	for id := range a.cgroups {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	out := make([]AutopilotCgroupStatus, 0, len(ids))
	for _, id := range ids {
		cg := a.cgroups[id]
		s := cg.status
		s.ObservedBinaries = len(cg.binaries)
		if len(cg.inodes) > s.ObservedBinaries {
			s.ObservedBinaries = len(cg.inodes)
		}
		out = append(out, s)
	}
	return out
}

// Promotions returns the total number of successful promotions.
func (a *Autopilot) Promotions() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.promotions
}

// Reversions returns the total number of successful reverts.
func (a *Autopilot) Reversions() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reversions
}
