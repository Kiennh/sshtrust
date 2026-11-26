package agent

import "golang.org/x/sys/windows"

// enableVTOutput turns on ANSI escape processing for the console output
// handle (Windows Terminal has it already; the classic console may not) and
// returns a function that puts the previous mode back.
func enableVTOutput(fd int) (restore func()) {
	h := windows.Handle(fd)
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return func() {}
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return func() {}
	}
	if err := windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		return func() {}
	}
	return func() { _ = windows.SetConsoleMode(h, mode) }
}
