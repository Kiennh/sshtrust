//go:build unix && !linux

package node

import "syscall"

// setChildDeathSig has no equivalent here: the node only runs on Linux servers.
func setChildDeathSig(*syscall.SysProcAttr) {}
