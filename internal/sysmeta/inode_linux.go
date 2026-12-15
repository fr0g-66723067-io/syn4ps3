//go:build linux

package sysmeta

import (
	"os"
	"syscall"
)

func fileInode(fi os.FileInfo) (uint64, bool) {
	if fi == nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return st.Ino, true
}
