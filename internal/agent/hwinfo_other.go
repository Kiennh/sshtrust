//go:build !darwin

package agent

import "runtime"

func osVersion() string    { return runtime.GOOS + "/" + runtime.GOARCH }
func serialNumber() string { return "" }
