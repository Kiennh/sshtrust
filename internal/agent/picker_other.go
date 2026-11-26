//go:build !windows

package agent

// enableVTOutput is a no-op: unix terminals interpret ANSI sequences.
func enableVTOutput(fd int) (restore func()) { return func() {} }
