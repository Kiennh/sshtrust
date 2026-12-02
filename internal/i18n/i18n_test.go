package i18n

import "testing"

func TestNormalize(t *testing.T) {
	for input, want := range map[string]Language{
		"vi": VI, "vi-VN": VI, "VI_vn": VI,
		"en": EN, "en-US": EN, "EN_gb": EN,
		"fr-FR": "", "": "",
	} {
		if got := Normalize(input); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestResolvePrecedence(t *testing.T) {
	lookup := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	if got := Resolve("en", lookup(map[string]string{"SSHTRUST_LANG": "vi"}), "vi"); got != EN {
		t.Fatalf("explicit language = %q, want en", got)
	}
	if got := Resolve("", lookup(map[string]string{"SSHTRUST_LANG": "vi", "LANG": "en_US.UTF-8"}), "en"); got != VI {
		t.Fatalf("SSHTRUST_LANG = %q, want vi", got)
	}
	if got := Resolve("", lookup(map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "vi_VN.UTF-8"}), "vi"); got != EN {
		t.Fatalf("LC_ALL = %q, want en", got)
	}
	if got := Resolve("", lookup(map[string]string{"LANG": "vi_VN.UTF-8"}), "en"); got != VI {
		t.Fatalf("LANG = %q, want vi", got)
	}
	if got := Resolve("", lookup(map[string]string{}), "fr"); got != EN {
		t.Fatalf("fallback = %q, want en", got)
	}
}

func TestCatalogsHaveSameKeys(t *testing.T) {
	vi, en := CatalogKeys(VI), CatalogKeys(EN)
	if len(vi) != len(en) {
		t.Fatalf("catalog sizes differ: vi=%d en=%d", len(vi), len(en))
	}
	for key := range vi {
		if _, ok := en[key]; !ok {
			t.Errorf("English catalog missing %q", key)
		}
	}
	for key := range en {
		if _, ok := vi[key]; !ok {
			t.Errorf("Vietnamese catalog missing %q", key)
		}
	}
}

func TestTranslationFallsBackToVietnamese(t *testing.T) {
	SetLanguage("en")
	if got := T("error.login_required"); got != "sign-in required" {
		t.Fatalf("English translation = %q", got)
	}
	if got := T("error.login_required_for_test"); got == "" {
		t.Fatal("expected translated message")
	}
	SetLanguage("vi")
	if got := T("error.login_required"); got != "cần đăng nhập" {
		t.Fatalf("Vietnamese translation = %q", got)
	}
}
