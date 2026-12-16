package sysmeta

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	unixWallClockThresholdNS = 1_000_000_000_000_000_000 // 2001-09-09 in Unix ns
	bootTimeRefreshInterval  = 60 * time.Second
)

var (
	bootTimeMu          sync.Mutex
	bootTimeNS          int64
	bootTimeLastRefresh time.Time
)

// KtimeToWallTime converts a kernel monotonic bpf_ktime_get_ns() timestamp
// into a UTC wall-clock time. Zero yields the current time; values that are
// already Unix wall-clock nanoseconds are passed through. Monotonic uptime
// nanoseconds are anchored against the system boot wall time derived from
// /proc/uptime.
func KtimeToWallTime(ktimeNS uint64) time.Time {
	if ktimeNS == 0 {
		return time.Now().UTC()
	}
	if ktimeNS >= unixWallClockThresholdNS {
		return time.Unix(0, int64(ktimeNS)).UTC()
	}
	bootWallNS := estimateBootTimeNS(ktimeNS)
	return time.Unix(0, bootWallNS+int64(ktimeNS)).UTC()
}

// KtimeToWallTimeWithBoot converts a monotonic kernel timestamp using an
// explicit boot wall time. It is deterministic and intended for tests.
func KtimeToWallTimeWithBoot(ktimeNS uint64, bootTime time.Time) time.Time {
	if ktimeNS == 0 {
		return time.Now().UTC()
	}
	if ktimeNS >= unixWallClockThresholdNS {
		return time.Unix(0, int64(ktimeNS)).UTC()
	}
	return time.Unix(0, bootTime.UnixNano()+int64(ktimeNS)).UTC()
}

// estimateBootTimeNS returns the cached boot wall time in Unix nanoseconds,
// refreshed at most once per 60s. On non-Linux systems where /proc/uptime is
// unavailable it anchors against the first observed monotonic timestamp.
func estimateBootTimeNS(ktimeNS uint64) int64 {
	now := time.Now()
	bootTimeMu.Lock()
	defer bootTimeMu.Unlock()
	if bootTimeNS != 0 && now.Sub(bootTimeLastRefresh) < bootTimeRefreshInterval {
		return bootTimeNS
	}
	if ns, ok := bootTimeFromProcUptime(now); ok {
		bootTimeNS = ns
		bootTimeLastRefresh = now
		return bootTimeNS
	}
	if bootTimeNS == 0 {
		bootTimeNS = now.UnixNano() - int64(ktimeNS)
	}
	bootTimeLastRefresh = now
	return bootTimeNS
}

func bootTimeFromProcUptime(now time.Time) (int64, bool) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	uptimeSec, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || uptimeSec < 0 {
		return 0, false
	}
	return now.UnixNano() - int64(uptimeSec*1e9), true
}
