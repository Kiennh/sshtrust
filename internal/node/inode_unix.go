//go:build unix

package node

import (
	"os"
	"syscall"
)

// fileID identifies the file behind fi (inode) so log rotation can be told
// from "the same file grew".
func fileID(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
