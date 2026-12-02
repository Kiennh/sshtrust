package agent

import (
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

func TestEnglishTranslationsForCoreErrors(t *testing.T) {
	previous := i18n.CurrentLanguage()
	t.Cleanup(func() { i18n.SetLanguage(string(previous)) })
	i18n.SetLanguage("en")

	if _, err := ParseTarget(":bad"); err == nil || !strings.Contains(err.Error(), "server:account") {
		t.Fatalf("ParseTarget English error = %v", err)
	}
	if _, err := CompletionScript("tcsh", &CmdSpec{}, "sshtrust"); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("CompletionScript English error = %v", err)
	}
	if err := ValidServer(api.MyServer{Name: "bad name", Hostname: "host", Port: 22}); err == nil || !strings.Contains(err.Error(), "invalid server name") {
		t.Fatalf("ValidServer English error = %v", err)
	}
	if got := HumanDuration(0); got != "expired" {
		t.Fatalf("HumanDuration English = %q", got)
	}
}
