package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/i18n"
)

// useEnglish runs one test as if the user had SSHTRUST_LANG=en. The language is
// restored to Vietnamese afterwards, which TestMain pins for the other tests.
func useEnglish(t *testing.T) {
	t.Helper()
	t.Setenv("SSHTRUST_LANG", "en")
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage("vi") })
}

func TestExtractLanguageFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want []string
		lang string
	}{
		{name: "before command", args: []string{"--lang", "en", "status"}, want: []string{"status"}, lang: "en"},
		{name: "after command", args: []string{"status", "--lang=vi", "--json"}, want: []string{"status", "--json"}, lang: "vi"},
		{name: "last wins", args: []string{"--lang=vi", "status", "--lang", "en"}, want: []string{"status"}, lang: "en"},
		{name: "ssh delimiter", args: []string{"ssh", "host", "--", "--lang", "en"}, want: []string{"ssh", "host", "--", "--lang", "en"}, lang: ""},
		{name: "remote command keeps its own --lang", args: []string{"ssh", "host", "--", "ls", "--lang", "fr"}, want: []string{"ssh", "host", "--", "ls", "--lang", "fr"}, lang: ""},
		{name: "sshtrust flag before the delimiter", args: []string{"ssh", "host", "--lang", "vi", "--", "-v"}, want: []string{"ssh", "host", "--", "-v"}, lang: "vi"},
		{name: "no flag", args: []string{"servers", "--json"}, want: []string{"servers", "--json"}, lang: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, lang, err := extractLanguageFlag(tc.args)
			if err != nil || !reflect.DeepEqual(got, tc.want) || lang != tc.lang {
				t.Fatalf("extractLanguageFlag(%#v) = %#v, %q, %v; want %#v, %q, nil", tc.args, got, lang, err, tc.want, tc.lang)
			}
		})
	}
}

func TestExtractLanguageFlagRejectsBadValues(t *testing.T) {
	for _, args := range [][]string{
		{"status", "--lang"},
		{"--lang", "fr", "status"},
		{"--lang=zz", "status"},
		{"--lang", "", "status"},
		{"--lang", "--", "ls"},
	} {
		if _, _, err := extractLanguageFlag(args); err == nil {
			t.Errorf("extractLanguageFlag(%#v): want an error", args)
		}
	}
}

func TestLanguageFlagErrorIsShownInTheLanguageInForce(t *testing.T) {
	useEnglish(t)
	code, _, errw := runIn(t, t.TempDir(), "--lang", "fr", "status")
	if code != 2 || !strings.Contains(errw, `--lang "fr" is not supported: use vi or en`) {
		t.Fatalf("exit %d, stderr %q", code, errw)
	}
}

func TestMissingLanguageValueIsAnError(t *testing.T) {
	useEnglish(t)
	code, _, errw := runIn(t, t.TempDir(), "status", "--lang")
	if code != 2 || !strings.Contains(errw, "--lang needs a value: vi or en") {
		t.Fatalf("exit %d, stderr %q", code, errw)
	}
}

func TestHelpInEnglish(t *testing.T) {
	useEnglish(t)
	for args, want := range map[string]string{
		"ssh --help":        "Flags:",
		"ca --help":         "Manage the CAs sshtrust connects to",
		"servers --help":    "List servers you can access",
		"completion --help": "Usage:",
	} {
		code, out, errw := runIn(t, t.TempDir(), strings.Fields(args)...)
		all := out + errw
		if code != 0 || !strings.Contains(all, want) {
			t.Errorf("%s: exit %d, want %q in:\n%s", args, code, want, all)
		}
		for _, vi := range []string{"Dùng:", "Cờ:", "Lệnh:"} {
			if strings.Contains(all, vi) {
				t.Errorf("%s: Vietnamese label %q in English help:\n%s", args, vi, all)
			}
		}
	}
}

func TestCAListAndAddInEnglish(t *testing.T) {
	useEnglish(t)
	root := t.TempDir()
	if code, out, errw := runIn(t, root, "ca", "list"); code != 0 || !strings.Contains(out, "No CA yet.") {
		t.Fatalf("ca list: exit %d, out %q, err %q", code, out, errw)
	}
	if code, _, errw := runIn(t, root, "ca", "add"); code != 2 || !strings.Contains(errw, "usage: sshtrust ca add <ca_url> [--name NAME]") {
		t.Fatalf("ca add without url: exit %d, err %q", code, errw)
	}
}

func TestServersTableInEnglish(t *testing.T) {
	e := newTestEnv(t)
	e.seed()
	useEnglish(t)
	e.reset()
	if code := e.exec("servers"); code != 0 {
		t.Fatalf("servers: exit %d: %s", code, e.errw)
	}
	out := e.out.String()
	for _, want := range []string{"NAME", "ACCOUNT", "FLAGS", "EXPIRES", "DESCRIPTION", "sshd-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("English servers table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "TÊN") || strings.Contains(out, "CỜ") {
		t.Errorf("Vietnamese header in English table:\n%s", out)
	}
}

func TestUnknownFlagInEnglish(t *testing.T) {
	e := newTestEnv(t)
	useEnglish(t)
	if code := e.exec("servers", "--bogus"); code == 0 || !strings.Contains(e.errw.String(), "invalid flag: --bogus (see --help)") {
		t.Fatalf("exit %d, stderr %q", code, e.errw.String())
	}
}
