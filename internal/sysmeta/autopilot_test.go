package sysmeta

import (
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutopilotCleanSoakPromoteAndRevert(t *testing.T) {
	const cg = uint64(100)
	var promotedCg uint64
	var promotedBins []string
	var revertedCg, revertedDelta uint64

	c := NewAutopilot(AutopilotConfig{
		SoakWindow:                  10 * time.Minute,
		MaxDenySpike:                5,
		MaxAllowedBinariesPerCgroup: 4,
		OnPromote: func(cgroupID uint64, binaries []string) error {
			promotedCg = cgroupID
			promotedBins = append([]string(nil), binaries...)
			return nil
		},
		OnRevert: func(cgroupID uint64, denyDelta uint64) error {
			revertedCg = cgroupID
			revertedDelta = denyDelta
			return nil
		},
	})

	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	// Observe benign binaries, including more than the cap to verify capping.
	c.Observe(cg, 0, 255, 200, "/usr/bin/ls", t0)
	c.Observe(cg, 0, 255, 200, "/usr/bin/cat", t0)
	c.Observe(cg, 0, 255, 200, "/usr/bin/id", t0)
	c.Observe(cg, 0, 255, 200, "/usr/bin/whoami", t0)
	c.Observe(cg, 0, 255, 200, "/usr/bin/extra", t0)
	// cgroup 0 is ignored.
	c.Observe(0, 0, 255, 200, "/ignored", t0)
	if got := c.Status(); len(got) != 1 || got[0].ObservedBinaries != 4 {
		t.Fatalf("Status after observe = %+v, want 1 cgroup with 4 binaries", got)
	}

	// Before soak window: no promotion.
	p, rv := c.Tick(t0.Add(9*time.Minute), 0)
	if len(p) != 0 || len(rv) != 0 {
		t.Fatalf("premature tick p=%v rv=%v", p, rv)
	}

	// At soak window: promote.
	p, rv = c.Tick(t0.Add(10*time.Minute), 100)
	if len(p) != 1 || p[0] != cg || len(rv) != 0 {
		t.Fatalf("promote tick p=%v rv=%v, want [%d]", p, rv, cg)
	}
	if promotedCg != cg {
		t.Fatalf("OnPromote cgroup = %d, want %d", promotedCg, cg)
	}
	if !reflect.DeepEqual(promotedBins, []string{"/usr/bin/cat", "/usr/bin/id", "/usr/bin/ls", "/usr/bin/whoami"}) {
		t.Fatalf("OnPromote binaries = %v", promotedBins)
	}
	if c.Promotions() != 1 {
		t.Fatalf("Promotions = %d, want 1", c.Promotions())
	}
	st := c.Status()[0]
	if st.State != AutopilotStatePromoted || st.DenyBaseline != 100 || !st.PromotedAt.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("status after promote = %+v", st)
	}

	// Deny delta within spike threshold: no revert.
	p, rv = c.Tick(t0.Add(11*time.Minute), 105)
	if len(p) != 0 || len(rv) != 0 {
		t.Fatalf("within-spike tick p=%v rv=%v", p, rv)
	}

	// Deny spike above threshold: revert.
	p, rv = c.Tick(t0.Add(12*time.Minute), 106)
	if len(p) != 0 || len(rv) != 1 || rv[0] != cg {
		t.Fatalf("revert tick p=%v rv=%v, want revert %d", p, rv, cg)
	}
	if revertedCg != cg || revertedDelta != 6 {
		t.Fatalf("OnRevert cg=%d delta=%d, want %d/6", revertedCg, revertedDelta, cg)
	}
	if c.Reversions() != 1 {
		t.Fatalf("Reversions = %d, want 1", c.Reversions())
	}
	if st := c.Status()[0]; st.State != AutopilotStateReverted {
		t.Fatalf("state after revert = %q", st.State)
	}

	// Subsequent ticks must not flap/re-promote.
	for i := range 3 {
		p, rv = c.Tick(t0.Add(time.Duration(13+i)*time.Hour), 106)
		if len(p) != 0 || len(rv) != 0 {
			t.Fatalf("post-revert tick %d flapped: p=%v rv=%v", i, p, rv)
		}
	}
	if c.Promotions() != 1 || c.Reversions() != 1 {
		t.Fatalf("counters after post-revert ticks = %d/%d, want 1/1", c.Promotions(), c.Reversions())
	}
}

func TestAutopilotAlertsResetSoak(t *testing.T) {
	const cg = uint64(7)
	c := NewAutopilot(AutopilotConfig{SoakWindow: time.Hour})

	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	c.Observe(cg, 0, 255, 200, "/bin/sh", t0)

	// Alert during soak (class != 0, conf >= threshold) resets timer.
	tAlert := t0.Add(30 * time.Minute)
	c.Observe(cg, 2, 220, 200, "", tAlert)

	// Original soak deadline would have passed, but timer was reset to tAlert.
	p, _ := c.Tick(t0.Add(90*time.Minute), 0)
	if len(p) != 0 {
		t.Fatalf("alerting cgroup promoted prematurely at %v", p)
	}
	st := c.Status()[0]
	if st.State != AutopilotStateSoaking || st.AlertsDuringSoak != 1 || !st.FirstSeen.Equal(tAlert) {
		t.Fatalf("status after alert = %+v", st)
	}

	// Even after tAlert + SoakWindow, AlertsDuringSoak != 0 blocks promotion.
	p, _ = c.Tick(tAlert.Add(time.Hour), 0)
	if len(p) != 0 {
		t.Fatalf("noisy cgroup should never be promoted: %v", p)
	}
	if c.Promotions() != 0 {
		t.Fatalf("Promotions = %d, want 0", c.Promotions())
	}

	// Below-threshold classification does not count as an alert.
	const cg2 = uint64(8)
	c.Observe(cg2, 0, 255, 200, "/bin/ok", t0)
	c.Observe(cg2, 2, 100, 200, "", t0.Add(10*time.Minute))
	p, _ = c.Tick(t0.Add(time.Hour), 0)
	if len(p) != 1 || p[0] != cg2 {
		t.Fatalf("clean cgroup promotion = %v, want [%d]", p, cg2)
	}
}

func TestAutopilotCallbackDoesNotDeadlock(t *testing.T) {
	const cg = uint64(42)
	var a *Autopilot
	a = NewAutopilot(AutopilotConfig{
		SoakWindow:   10 * time.Minute,
		MaxDenySpike: 5,
		OnPromote: func(cgroupID uint64, binaries []string) error {
			// Must not deadlock while Tick runs.
			_ = a.Status()
			_ = a.Promotions()
			a.Observe(cgroupID+1, 0, 255, 200, "/bin/cb", time.Now())
			return nil
		},
		OnRevert: func(cgroupID uint64, denyDelta uint64) error {
			_ = a.Reversions()
			_ = a.Promotions()
			a.Observe(cgroupID+1, 0, 255, 200, "/bin/cb2", time.Now())
			return nil
		},
	})

	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	a.Observe(cg, 0, 255, 200, "/bin/sh", t0)

	done := make(chan struct{})
	go func() {
		defer close(done)
		p, _ := a.Tick(t0.Add(10*time.Minute), 100)
		if len(p) != 1 || p[0] != cg {
			t.Errorf("promote tick = %v, want [%d]", p, cg)
			return
		}
		_, rv := a.Tick(t0.Add(11*time.Minute), 106)
		if len(rv) != 1 || rv[0] != cg {
			t.Errorf("revert tick = %v, want [%d]", rv, cg)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Tick deadlocked while callback called Stats/Observe")
	}
}

func TestAutopilotObserveWithInodePromotion(t *testing.T) {
	const cg = uint64(77)
	var promotedCalled atomic.Bool
	var gotInodes []AutopilotInodeRef
	var gotBinaries []string
	var a *Autopilot
	a = NewAutopilot(AutopilotConfig{
		SoakWindow:                  10 * time.Minute,
		MaxAllowedBinariesPerCgroup: 3,
		OnPromote: func(uint64, []string) error {
			t.Error("OnPromote must not be called when OnPromoteInodes is set")
			return nil
		},
		OnPromoteInodes: func(cgroupID uint64, binaries []string, inodes []AutopilotInodeRef) error {
			// Must not deadlock while Tick holds no a.mu (also exercises -race).
			_ = a.Status()
			_ = a.Promotions()
			a.Observe(cgroupID+1, 0, 255, 200, "/bin/other", time.Now())
			gotBinaries = append([]string(nil), binaries...)
			gotInodes = append([]AutopilotInodeRef(nil), inodes...)
			promotedCalled.Store(true)
			return nil
		},
	})

	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	// Observe out of order with a duplicate (dev, ino) and a zero ino, then
	// exceed the cap of 3.
	a.ObserveWithInode(cg, 0, 255, 200, "/usr/bin/b", 2, 10, t0)
	a.ObserveWithInode(cg, 0, 255, 200, "/usr/bin/a", 1, 20, t0)
	a.ObserveWithInode(cg, 0, 255, 200, "/usr/bin/b", 2, 10, t0) // duplicate inode
	a.ObserveWithInode(cg, 0, 255, 200, "/usr/bin/zero", 0, 0, t0)
	a.ObserveWithInode(cg, 0, 255, 200, "/usr/bin/c", 2, 5, t0)
	a.ObserveWithInode(cg, 0, 255, 200, "/usr/bin/overflow", 9, 9, t0)

	st := a.Status()
	if len(st) != 1 || st[0].ObservedBinaries != 3 {
		t.Fatalf("Status after observes = %+v, want 1 cgroup with 3 observed binaries", st)
	}

	p, rv := a.Tick(t0.Add(10*time.Minute), 0)
	if len(p) != 1 || p[0] != cg || len(rv) != 0 {
		t.Fatalf("promote tick p=%v rv=%v, want [%d]", p, rv, cg)
	}
	if !promotedCalled.Load() {
		t.Fatal("OnPromoteInodes was not invoked")
	}
	wantInodes := []AutopilotInodeRef{
		{Dev: 1, Ino: 20, Path: "/usr/bin/a"},
		{Dev: 2, Ino: 5, Path: "/usr/bin/c"},
		{Dev: 2, Ino: 10, Path: "/usr/bin/b"},
	}
	if !reflect.DeepEqual(gotInodes, wantInodes) {
		t.Fatalf("OnPromoteInodes inodes = %+v, want %+v", gotInodes, wantInodes)
	}
	wantBinaries := []string{"/usr/bin/a", "/usr/bin/b", "/usr/bin/zero"}
	if !reflect.DeepEqual(gotBinaries, wantBinaries) {
		t.Fatalf("OnPromoteInodes binaries = %v, want %v", gotBinaries, wantBinaries)
	}
}

func TestAutopilotDefaults(t *testing.T) {
	c := NewAutopilot(AutopilotConfig{})
	if c.cfg.SoakWindow != 24*time.Hour {
		t.Errorf("default SoakWindow = %v", c.cfg.SoakWindow)
	}
	if c.cfg.MaxDenySpike != 5 {
		t.Errorf("default MaxDenySpike = %d", c.cfg.MaxDenySpike)
	}
	if c.cfg.MaxAllowedBinariesPerCgroup != 32 {
		t.Errorf("default MaxAllowedBinariesPerCgroup = %d", c.cfg.MaxAllowedBinariesPerCgroup)
	}
}
