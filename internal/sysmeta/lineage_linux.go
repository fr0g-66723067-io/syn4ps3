//go:build linux

package sysmeta

import (
	"os"
	"strings"
)

const (
	defaultLineageDepth = 6
	maxCmdlineLen       = 256
)

// ResolveProcessLineage walks the parent chain starting at pid, returning up
// to maxDepth ProcessAncestor entries (the process itself first). A
// non-positive maxDepth defaults to 6. The walk stops at pid 0, at pid 1
// (after recording it), on a missing /proc entry, or on a cycle.
func ResolveProcessLineage(pid uint32, maxDepth int) []ProcessAncestor {
	if maxDepth <= 0 {
		maxDepth = defaultLineageDepth
	}
	var out []ProcessAncestor
	visited := make(map[uint32]struct{}, maxDepth)
	cur := pid
	for len(out) < maxDepth && cur != 0 {
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}

		stat, err := os.ReadFile("/proc/" + uitoa(uint64(cur)) + "/stat")
		if err != nil {
			break
		}
		comm, ppid, ok := parseProcStatLine(string(stat))
		if !ok {
			break
		}

		exe, _ := os.Readlink("/proc/" + uitoa(uint64(cur)) + "/exe")
		cmdline := readProcCmdline(cur)

		out = append(out, ProcessAncestor{
			PID:     cur,
			PPID:    ppid,
			Comm:    comm,
			Exe:     exe,
			Cmdline: cmdline,
		})

		if cur == 1 {
			break
		}
		cur = ppid
	}
	return out
}

func readProcCmdline(pid uint32) string {
	raw, err := os.ReadFile("/proc/" + uitoa(uint64(pid)) + "/cmdline")
	if err != nil || len(raw) == 0 {
		return ""
	}
	s := strings.ReplaceAll(string(raw), "\x00", " ")
	s = strings.TrimSpace(s)
	if len(s) > maxCmdlineLen {
		s = s[:maxCmdlineLen]
	}
	return s
}

func uitoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
