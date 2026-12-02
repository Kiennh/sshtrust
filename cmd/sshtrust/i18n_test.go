package main

import (
	"reflect"
	"testing"
)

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
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, lang := extractLanguageFlag(tc.args)
			if !reflect.DeepEqual(got, tc.want) || lang != tc.lang {
				t.Fatalf("extractLanguageFlag(%#v) = %#v, %q; want %#v, %q", tc.args, got, lang, tc.want, tc.lang)
			}
		})
	}
}
