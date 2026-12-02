package agent

import (
	"errors"
	"fmt"
	"github.com/evgcorp/sshtrust/internal/i18n"
	"io"
	"strings"
	"unicode/utf8"
)

// ErrCancelled means the user left the picker (Esc / Ctrl-C).
var ErrCancelled error = localizedSentinel{key: "agent.cancelled"}

// ErrNotTerminal means an interactive picker was requested without a TTY.
var ErrNotTerminal error = localizedSentinel{key: "agent.not_terminal"}

// PickItem is one row of the picker.
type PickItem struct {
	Label  string // main text (server or account name)
	Env    string // environment tag, empty for none
	Detail string // secondary text (host:port, description)
	Warn   string // highlighted note, e.g. "cần MFA"
	Search string // text matched by the filter (lower-cased on use)
}

// KeyKind is a decoded key press.
type KeyKind int

const (
	KeyRune KeyKind = iota
	KeyUp
	KeyDown
	KeyPageUp
	KeyPageDown
	KeyHome
	KeyEnd
	KeyEnter
	KeyEsc
	KeyCtrlC
	KeyBackspace
	KeyClear // Ctrl-U / Ctrl-W
)

// Key is one key press; R is set for KeyRune.
type Key struct {
	Kind KeyKind
	R    rune
}

// KeyReader yields key presses. Tests supply a scripted one.
type KeyReader interface{ ReadKey() (Key, error) }

// ---- pure model ----

type pickerModel struct {
	items []PickItem
	query []rune
	vis   []int // indexes into items that match the query
	sel   int   // position within vis
	top   int   // first visible row within vis
}

func newPickerModel(items []PickItem, query string) *pickerModel {
	m := &pickerModel{items: items, query: []rune(query)}
	m.refilter()
	return m
}

// matchWords reports whether every whitespace-separated word of query occurs
// in hay (case-insensitive).
func matchWords(hay, query string) bool {
	hay = strings.ToLower(hay)
	for _, w := range strings.Fields(strings.ToLower(query)) {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

func (m *pickerModel) refilter() {
	m.vis = m.vis[:0]
	q := string(m.query)
	for i, it := range m.items {
		if matchWords(it.Search+" "+it.Label, q) {
			m.vis = append(m.vis, i)
		}
	}
	m.sel, m.top = 0, 0
}

// handle applies a key. done is true when the picker should close (cancelled
// tells whether it was a cancel); rows is the number of visible item rows.
func (m *pickerModel) handle(k Key, rows int) (done, cancelled bool) {
	if rows < 1 {
		rows = 1
	}
	switch k.Kind {
	case KeyEsc, KeyCtrlC:
		return true, true
	case KeyEnter:
		return len(m.vis) > 0, false
	case KeyUp:
		m.sel--
	case KeyDown:
		m.sel++
	case KeyPageUp:
		m.sel -= rows
	case KeyPageDown:
		m.sel += rows
	case KeyHome:
		m.sel = 0
	case KeyEnd:
		m.sel = len(m.vis) - 1
	case KeyBackspace:
		if len(m.query) > 0 {
			m.query = m.query[:len(m.query)-1]
			m.refilter()
		}
	case KeyClear:
		if len(m.query) > 0 {
			m.query = m.query[:0]
			m.refilter()
		}
	case KeyRune:
		if k.R >= 0x20 && k.R != 0x7f {
			m.query = append(m.query, k.R)
			m.refilter()
		}
	}
	if m.sel >= len(m.vis) {
		m.sel = len(m.vis) - 1
	}
	if m.sel < 0 {
		m.sel = 0
	}
	if m.sel < m.top {
		m.top = m.sel
	}
	if m.sel >= m.top+rows {
		m.top = m.sel - rows + 1
	}
	return false, false
}

// chosen returns the index (into the original items) of the highlighted row.
func (m *pickerModel) chosen() (int, bool) {
	if len(m.vis) == 0 {
		return 0, false
	}
	return m.vis[m.sel], true
}

// fit cuts s to at most n runes, ending with an ellipsis when cut.
func fit(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func padRight(s string, n int) string {
	if c := utf8.RuneCountInString(s); c < n {
		return s + strings.Repeat(" ", n-c)
	}
	return s
}

// view renders the picker as lines, none wider than width-1 cells. All text
// that came from the CA is sanitized (Clean) before it is drawn.
func (m *pickerModel) view(title string, width, rows int, color bool) []string {
	if width < 20 {
		width = 20
	}
	maxw := width - 1
	dim, bold, off := "", "", ""
	hi, warnC := "", ""
	if color {
		dim, bold, off, hi, warnC = "\x1b[2m", "\x1b[1m", "\x1b[0m", "\x1b[7m", "\x1b[33m"
	}
	var lines []string
	lines = append(lines, bold+fit(title, maxw)+off)
	lines = append(lines, fit("> "+string(m.query)+"▏", maxw))
	labelW := 0
	for _, i := range m.vis {
		if w := utf8.RuneCountInString(Clean(m.items[i].Label)); w > labelW {
			labelW = w
		}
	}
	if labelW > 28 {
		labelW = 28
	}
	end := m.top + rows
	if end > len(m.vis) {
		end = len(m.vis)
	}
	if len(m.vis) == 0 {
		lines = append(lines, dim+i18n.T("agent.picker_no_match")+off)
	}
	for pos := m.top; pos < end; pos++ {
		it := m.items[m.vis[pos]]
		label := padRight(fit(Clean(it.Label), labelW), labelW)
		tag := ""
		if it.Env != "" {
			tag = " " + EnvTag(it.Env, color)
		}
		used := 2 + labelW
		if it.Env != "" {
			used += 1 + utf8.RuneCountInString(EnvTag(it.Env, false))
		}
		warn := ""
		warnW := 0
		if it.Warn != "" {
			w := "  ! " + Clean(it.Warn)
			warnW = utf8.RuneCountInString(w)
			warn = warnC + w + off
		}
		detail := ""
		if room := maxw - used - 2 - warnW; room > 4 && it.Detail != "" {
			detail = "  " + dim + fit(Clean(it.Detail), room) + off
		}
		if warnW > 0 && maxw-used-warnW < 0 {
			warn = ""
		}
		prefix := "  "
		if pos == m.sel {
			prefix = "▸ "
		}
		line := prefix + label + tag + detail + warn
		if pos == m.sel && color {
			// highlight only the label so the env colour stays readable
			line = prefix + hi + label + off + tag + detail + warn
		}
		lines = append(lines, line)
	}
	foot := fmt.Sprintf(i18n.T("agent.picker_footer"), len(m.vis), len(m.items))
	lines = append(lines, dim+fit(foot, maxw)+off)
	return lines
}

// PickerOptions tune RunPicker.
type PickerOptions struct {
	Width, Height int    // terminal size (defaults 80x24)
	Color         bool   // ANSI colours
	Query         string // initial filter text
}

// RunPicker shows an incremental-filter list on out and returns the index (into
// items) of the chosen entry, or ErrCancelled. It does not touch the terminal
// mode: the caller (PickInteractive) puts the terminal in raw mode, so the
// logic can be driven by a scripted KeyReader in tests. Lines end in "\r\n"
// because raw mode disables output post-processing.
func RunPicker(kr KeyReader, out io.Writer, title string, items []PickItem, opt PickerOptions) (int, error) {
	if len(items) == 0 {
		return 0, errors.New(i18n.T("agent.picker_empty"))
	}
	if opt.Width <= 0 {
		opt.Width = 80
	}
	if opt.Height <= 0 {
		opt.Height = 24
	}
	rows := opt.Height - 5 // title, prompt, footer and a spare line
	if rows > 12 {
		rows = 12
	}
	if rows < 3 {
		rows = 3
	}
	m := newPickerModel(items, opt.Query)
	drawn := 0
	erase := func() {
		if drawn > 0 {
			fmt.Fprint(out, "\r")
			if drawn > 1 {
				fmt.Fprintf(out, "\x1b[%dA", drawn-1)
			}
			fmt.Fprint(out, "\x1b[J")
		}
		drawn = 0
	}
	draw := func() {
		erase()
		lines := m.view(title, opt.Width, rows, opt.Color)
		fmt.Fprint(out, strings.Join(lines, "\r\n"))
		drawn = len(lines)
	}
	draw()
	for {
		k, err := kr.ReadKey()
		if err != nil {
			erase()
			if errors.Is(err, io.EOF) {
				return 0, ErrCancelled
			}
			return 0, err
		}
		done, cancelled := m.handle(k, rows)
		if done {
			erase()
			if cancelled {
				return 0, ErrCancelled
			}
			i, _ := m.chosen()
			return i, nil
		}
		draw()
	}
}

// ---- key decoding ----

// ParseKeys decodes a chunk of terminal input. A chunk that is exactly ESC is
// the Escape key; ESC followed by '[' or 'O' is an arrow/navigation sequence
// (which a terminal delivers in one read). Unknown sequences are dropped.
func ParseKeys(b []byte) []Key {
	var keys []Key
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == 0x1b:
			if i+1 == len(b) {
				keys = append(keys, Key{Kind: KeyEsc})
				i++
				break
			}
			if b[i+1] != '[' && b[i+1] != 'O' {
				i += 2 // Alt+key: ignore
				break
			}
			j := i + 2
			for j < len(b) && !(b[j] >= 0x40 && b[j] <= 0x7e) {
				j++
			}
			if j >= len(b) {
				i = len(b) // truncated sequence
				break
			}
			params := string(b[i+2 : j])
			switch b[j] {
			case 'A':
				keys = append(keys, Key{Kind: KeyUp})
			case 'B':
				keys = append(keys, Key{Kind: KeyDown})
			case 'H':
				keys = append(keys, Key{Kind: KeyHome})
			case 'F':
				keys = append(keys, Key{Kind: KeyEnd})
			case '~':
				switch params {
				case "5":
					keys = append(keys, Key{Kind: KeyPageUp})
				case "6":
					keys = append(keys, Key{Kind: KeyPageDown})
				case "1", "7":
					keys = append(keys, Key{Kind: KeyHome})
				case "4", "8":
					keys = append(keys, Key{Kind: KeyEnd})
				}
			}
			i = j + 1
		case c == 0x03 || c == 0x04:
			keys = append(keys, Key{Kind: KeyCtrlC})
			i++
		case c == '\r' || c == '\n':
			keys = append(keys, Key{Kind: KeyEnter})
			i++
		case c == 0x7f || c == 0x08:
			keys = append(keys, Key{Kind: KeyBackspace})
			i++
		case c == 0x15 || c == 0x17:
			keys = append(keys, Key{Kind: KeyClear})
			i++
		case c == 0x0e || c == '\t':
			keys = append(keys, Key{Kind: KeyDown})
			i++
		case c == 0x10:
			keys = append(keys, Key{Kind: KeyUp})
			i++
		case c < 0x20:
			i++
		default:
			r, size := utf8.DecodeRune(b[i:])
			if r != utf8.RuneError || size > 1 {
				keys = append(keys, Key{Kind: KeyRune, R: r})
			}
			i += size
		}
	}
	return keys
}

// ByteKeyReader adapts a raw byte stream (the terminal in raw mode).
type ByteKeyReader struct {
	R io.Reader
	q []Key
}

func (k *ByteKeyReader) ReadKey() (Key, error) {
	buf := make([]byte, 64)
	for len(k.q) == 0 {
		n, err := k.R.Read(buf)
		if n > 0 {
			k.q = ParseKeys(buf[:n])
		}
		if len(k.q) == 0 && err != nil {
			return Key{}, err
		}
	}
	key := k.q[0]
	k.q = k.q[1:]
	return key, nil
}
