package sysmeta

import "strings"

// ProcessAncestor describes one process in a parent chain walk.
type ProcessAncestor struct {
	PID     uint32 `json:"pid"`
	PPID    uint32 `json:"ppid"`
	Comm    string `json:"comm,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// parseProcStatLine parses /proc/<pid>/stat content. The comm field is
// enclosed in parentheses and may itself contain spaces or parentheses, so it
// is delimited by the first '(' and the LAST ')'.
func parseProcStatLine(stat string) (comm string, ppid uint32, ok bool) {
	open := strings.IndexByte(stat, '(')
	closeIdx := strings.LastIndexByte(stat, ')')
	if open < 0 || closeIdx <= open {
		return "", 0, false
	}
	comm = stat[open+1 : closeIdx]
	rest := strings.TrimSpace(stat[closeIdx+1:])
	if rest == "" {
		return comm, 0, false
	}
	fields := strings.Fields(rest)
	// fields[0] is state, fields[1] is ppid.
	if len(fields) < 2 {
		return comm, 0, false
	}
	ppid, ok = parseUint32(fields[1])
	if !ok {
		return comm, 0, false
	}
	return comm, ppid, true
}

// parseProcStatPPID returns the ppid from /proc/<pid>/stat content.
func parseProcStatPPID(stat string) (uint32, bool) {
	_, ppid, ok := parseProcStatLine(stat)
	return ppid, ok
}

func parseUint32(s string) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	var v uint64
	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
		if v > 0xffffffff {
			return 0, false
		}
	}
	return uint32(v), true
}
