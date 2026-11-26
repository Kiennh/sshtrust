package agent

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// scriptedKeys is a KeyReader fed from a fixed list; running out ends input.
type scriptedKeys struct{ keys []Key }

func (s *scriptedKeys) ReadKey() (Key, error) {
	if len(s.keys) == 0 {
		return Key{}, io.EOF
	}
	k := s.keys[0]
	s.keys = s.keys[1:]
	return k, nil
}

func typed(s string) []Key {
	var ks []Key
	for _, r := range s {
		ks = append(ks, Key{Kind: KeyRune, R: r})
	}
	return ks
}

func k(kind KeyKind) Key { return Key{Kind: kind} }

func items() []PickItem {
	return []PickItem{
		{Label: "db", Env: "dev", Detail: "db.internal:22 — Database", Search: "db db.internal Database dev ubuntu"},
		{Label: "db-prod", Env: "prod", Detail: "db1.prod:2222", Warn: "cần MFA", Search: "db-prod db1.prod prod root ubuntu"},
		{Label: "sshd-1", Env: "staging", Detail: "10.0.0.5:22", Search: "sshd-1 10.0.0.5 staging deploy"},
	}
}

func pick(t *testing.T, keys ...Key) (int, error, string) {
	t.Helper()
	var out bytes.Buffer
	i, err := RunPicker(&scriptedKeys{keys}, &out, "Chọn server", items(), PickerOptions{Width: 80, Height: 24})
	return i, err, out.String()
}

func TestPickerNavigateAndSelect(t *testing.T) {
	if i, err, _ := pick(t, k(KeyEnter)); err != nil || i != 0 {
		t.Fatalf("Enter selects the first row: %d %v", i, err)
	}
	if i, err, _ := pick(t, k(KeyDown), k(KeyEnter)); err != nil || i != 1 {
		t.Fatalf("down: %d %v", i, err)
	}
	if i, _, _ := pick(t, k(KeyDown), k(KeyDown), k(KeyDown), k(KeyDown), k(KeyEnter)); i != 2 {
		t.Fatalf("down past the end stays on the last row: %d", i)
	}
	if i, _, _ := pick(t, k(KeyUp), k(KeyEnter)); i != 0 {
		t.Fatalf("up at the top stays: %d", i)
	}
	if i, _, _ := pick(t, k(KeyEnd), k(KeyEnter)); i != 2 {
		t.Fatalf("End: %d", i)
	}
	if i, _, _ := pick(t, k(KeyEnd), k(KeyHome), k(KeyEnter)); i != 0 {
		t.Fatalf("Home: %d", i)
	}
	if i, _, _ := pick(t, k(KeyPageDown), k(KeyEnter)); i != 2 {
		t.Fatalf("PageDown: %d", i)
	}
}

func TestPickerFilterByTyping(t *testing.T) {
	// "prod" matches only db-prod (index 1 of the original list).
	if i, err, _ := pick(t, append(typed("prod"), k(KeyEnter))...); err != nil || i != 1 {
		t.Fatalf("filter prod: %d %v", i, err)
	}
	// Matches the description, case-insensitive; the index refers to the original list.
	if i, _, _ := pick(t, append(typed("DATABASE"), k(KeyEnter))...); i != 0 {
		t.Fatalf("filter on description: %d", i)
	}
	// Every word must match.
	if i, _, _ := pick(t, append(typed("ubuntu prod"), k(KeyEnter))...); i != 1 {
		t.Fatalf("two words: %d", i)
	}
	// Backspace widens the filter again; down moves within the filtered rows.
	keys := append(typed("dbx"), k(KeyBackspace), k(KeyDown), k(KeyEnter))
	if i, _, _ := pick(t, keys...); i != 1 {
		t.Fatalf("backspace then down: %d", i)
	}
	// Ctrl-U clears the filter.
	keys = append(typed("sshd"), k(KeyClear), k(KeyEnter))
	if i, _, _ := pick(t, keys...); i != 0 {
		t.Fatalf("clear: %d", i)
	}
	// Enter with no match does nothing; the picker keeps waiting (then input ends).
	keys = append(typed("zzzz"), k(KeyEnter))
	if _, err, _ := pick(t, keys...); !errors.Is(err, ErrCancelled) {
		t.Fatalf("Enter on an empty result must not select: %v", err)
	}
}

func TestPickerCancel(t *testing.T) {
	for name, key := range map[string]Key{"esc": k(KeyEsc), "ctrl-c": k(KeyCtrlC)} {
		if _, err, out := pick(t, key); !errors.Is(err, ErrCancelled) {
			t.Errorf("%s: %v", name, err)
		} else if !strings.HasSuffix(out, "\x1b[J") {
			t.Errorf("%s: the picker must erase itself before returning: %q", name, out[max0(len(out)-20):])
		}
	}
	if _, err, _ := pick(t); !errors.Is(err, ErrCancelled) {
		t.Fatalf("EOF on input counts as cancel (no hang): %v", err)
	}
	if _, err := RunPicker(&scriptedKeys{}, io.Discard, "t", nil, PickerOptions{}); err == nil {
		t.Fatal("an empty list is an error, not a hang")
	}
}

func max0(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func TestPickerInitialQueryAndScrolling(t *testing.T) {
	var out bytes.Buffer
	i, err := RunPicker(&scriptedKeys{[]Key{k(KeyEnter)}}, &out, "t", items(), PickerOptions{Query: "prod"})
	if err != nil || i != 1 {
		t.Fatalf("initial query: %d %v", i, err)
	}
	// 40 rows in a short terminal: the selection stays inside the window.
	many := make([]PickItem, 40)
	for n := range many {
		many[n] = PickItem{Label: strings.Repeat("s", 1) + string(rune('a'+n%26)) + string(rune('a'+n/26)), Search: "x"}
	}
	m := newPickerModel(many, "")
	for n := 0; n < 30; n++ {
		m.handle(k(KeyDown), 5)
	}
	if m.sel != 30 || m.sel < m.top || m.sel >= m.top+5 {
		t.Fatalf("selection %d outside window [%d,%d)", m.sel, m.top, m.top+5)
	}
	lines := m.view("t", 80, 5, false)
	if len(lines) != 5+3 { // title + prompt + 5 rows + footer
		t.Fatalf("view has %d lines", len(lines))
	}
}

func TestPickerViewFitsAndSanitizes(t *testing.T) {
	evil := []PickItem{{Label: "x\x1b[2Jy", Env: "dev\x1b[31m", Detail: "d\x1b]0;pwn\x07" + strings.Repeat("long", 80), Warn: "w\nz", Search: "x"}}
	m := newPickerModel(evil, "")
	for _, width := range []int{20, 40, 80} {
		for _, color := range []bool{false, true} {
			for _, line := range m.view("t", width, 5, color) {
				plain := stripSGR(line)
				if strings.ContainsAny(plain, "\x1b\x07\n\r") {
					t.Fatalf("control characters from the CA reached the terminal: %q", line)
				}
				if n := utf8.RuneCountInString(plain); n > width-1 {
					t.Fatalf("width %d: line has %d cells: %q", width, n, plain)
				}
			}
		}
	}
	lines := m.view("t", 80, 5, true)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "\x1b[1;97;41m[DEV") && !strings.Contains(joined, "DEV") {
		t.Fatalf("env tag missing: %q", joined)
	}
}

// stripSGR removes the colour sequences the picker itself emits.
func stripSGR(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestPickerProdIsHighlighted(t *testing.T) {
	m := newPickerModel(items(), "prod")
	if v := strings.Join(m.view("t", 100, 5, true), "\n"); !strings.Contains(v, "\x1b[1;97;41m[PROD]") || !strings.Contains(v, "cần MFA") {
		t.Fatalf("prod tag and MFA reminder expected: %q", v)
	}
	if v := strings.Join(m.view("t", 100, 5, false), "\n"); strings.Contains(v, "\x1b") {
		t.Fatalf("no colour requested: %q", v)
	}
}

func TestParseKeys(t *testing.T) {
	cases := []struct {
		in   string
		want []Key
	}{
		{"\x1b[A", []Key{k(KeyUp)}},
		{"\x1b[B", []Key{k(KeyDown)}},
		{"\x1bOA", []Key{k(KeyUp)}}, // application cursor mode
		{"\x1b", []Key{k(KeyEsc)}},
		{"\x1b[5~\x1b[6~", []Key{k(KeyPageUp), k(KeyPageDown)}},
		{"\x1b[H\x1b[F", []Key{k(KeyHome), k(KeyEnd)}},
		{"\x1b[1;5C", nil}, // Ctrl-Right: ignored, consumed whole
		{"\r", []Key{k(KeyEnter)}},
		{"\n", []Key{k(KeyEnter)}},
		{"\x03", []Key{k(KeyCtrlC)}},
		{"\x7f\x08", []Key{k(KeyBackspace), k(KeyBackspace)}},
		{"\x15", []Key{k(KeyClear)}},
		{"\t", []Key{k(KeyDown)}},
		{"ab", typed("ab")},
		{"ễ", typed("ễ")},
		{"a\x1b[Bb", []Key{{Kind: KeyRune, R: 'a'}, k(KeyDown), {Kind: KeyRune, R: 'b'}}},
		{"\x1b[", nil}, // truncated sequence
		{"\xff", nil},  // invalid UTF-8
		{"\x00\x01", nil},
	}
	for _, c := range cases {
		if got := ParseKeys([]byte(c.in)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseKeys(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestByteKeyReader(t *testing.T) {
	kr := &ByteKeyReader{R: strings.NewReader("a\x1b[B\r")}
	var got []Key
	for {
		key, err := kr.ReadKey()
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
		got = append(got, key)
	}
	if !reflect.DeepEqual(got, []Key{{Kind: KeyRune, R: 'a'}, k(KeyDown), k(KeyEnter)}) {
		t.Fatalf("%v", got)
	}
}

// Raw terminals drop output post-processing, so a bare "\n" would stair-step.
func TestPickerOutputUsesCRLF(t *testing.T) {
	_, _, out := pick(t, k(KeyEsc))
	if strings.Contains(strings.ReplaceAll(out, "\r\n", ""), "\n") {
		t.Fatalf("bare LF in raw-mode output: %q", out)
	}
}
