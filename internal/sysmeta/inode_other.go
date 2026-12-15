//go:build !linux

package sysmeta

import "os"

func fileInode(fi os.FileInfo) (uint64, bool) {
	return 0, false
}
