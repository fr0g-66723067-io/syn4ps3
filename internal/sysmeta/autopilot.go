package sysmeta

import (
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
	OnPromote                   func(cgroupID uint64, binaries []string) error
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
	ObservedBinaries int
}

type autopilotCgroup struct {
	status   AutopilotCgroupStatus
	binaries map[string]struct{}
	inodes   map[[2]uint64]string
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
			cg.status.ObservedBinaries = len(binaries)
			if len(inodes) > cg.status.ObservedBinaries {
				cg.status.ObservedBinaries = len(inodes)
			}
			toPromote = append(toPromote, promoteCandidate{id: id, binaries: binaries, inodes: inodes})

		case AutopilotStatePromoted:
			if currentLSMDeny < cg.status.DenyBaseline {
				continue
			}
			delta := currentLSMDeny - cg.status.DenyBaseline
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
		cg.status.DenyBaseline = currentLSMDeny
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
