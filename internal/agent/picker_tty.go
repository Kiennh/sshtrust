package agent

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

// IsInteractive reports whether both stdin and stdout are terminals.
func IsInteractive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

// PickInteractive runs RunPicker on the real terminal: raw mode on stdin, the
// cursor hidden while drawing. The terminal is restored on every exit path:
// normal return, error, panic (deferred) and SIGINT/SIGTERM (handler).
func PickInteractive(title string, items []PickItem, query string) (int, error) {
	if !IsInteractive() {
		return 0, ErrNotTerminal
	}
	in, out := int(os.Stdin.Fd()), os.Stdout
	old, err := term.MakeRaw(in)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrNotTerminal, err)
	}
	restoreVT := enableVTOutput(int(out.Fd()))
	var restored bool
	restore := func() {
		if restored {
			return
		}
		restored = true
		fmt.Fprint(out, "\x1b[?25h") // show cursor
		_ = term.Restore(in, old)
		restoreVT()
	}
	defer restore()

	// Ctrl-C arrives as a byte in raw mode, but a kill from outside must not
	// leave the terminal raw either.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		if _, ok := <-sig; ok {
			restore()
			fmt.Fprintln(out)
			os.Exit(130)
		}
	}()

	w, h, err := term.GetSize(int(out.Fd()))
	if err != nil {
		w, h = 80, 24
	}
	fmt.Fprint(out, "\x1b[?25l") // hide cursor
	idx, err := RunPicker(&ByteKeyReader{R: os.Stdin}, out, title, items, PickerOptions{
		Width: w, Height: h, Color: os.Getenv("NO_COLOR") == "", Query: query,
	})
	return idx, err
}
