//go:build !unix

package node

import "os"

// fileID is unavailable here; rotation is then detected by truncation only.
func fileID(os.FileInfo) uint64 { return 0 }
