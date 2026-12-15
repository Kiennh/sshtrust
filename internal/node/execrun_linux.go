//go:build linux

package node

import "syscall"

// setChildDeathSig makes the kernel send SIGKILL to the child when sshtrust-node
// dies by any means (SIGKILL, a crash, a closed session), so no profile outlives its node.
func setChildDeathSig(a *syscall.SysProcAttr) { a.Pdeathsig = syscall.SIGKILL }
