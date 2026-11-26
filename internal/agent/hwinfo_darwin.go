//go:build darwin

package agent

import (
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

var serialRE = regexp.MustCompile(`"IOPlatformSerialNumber"\s*=\s*"([^"]+)"`)

// osVersion returns e.g. "macOS 26.6 (arm64)".
func osVersion() string {
	out, err := exec.Command("sw_vers", "-productVersion").Output()
	if err != nil {
		return runtime.GOOS + "/" + runtime.GOARCH
	}
	return "macOS " + strings.TrimSpace(string(out)) + " (" + runtime.GOARCH + ")"
}

// serialNumber returns the hardware serial, or "" when unavailable.
func serialNumber() string {
	out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	return parseSerial(string(out))
}

func parseSerial(ioregOutput string) string {
	if m := serialRE.FindStringSubmatch(ioregOutput); m != nil {
		return m[1]
	}
	return ""
}
