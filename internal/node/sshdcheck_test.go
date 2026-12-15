package node

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindForceCommandCleanConfig(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	writeCfg(t, main, "# ForceCommand in a comment is not a directive\nPasswordAuthentication no\nMatch User alice\n  X11Forwarding no\n")
	got, err := FindForceCommand(main)
	if err != nil || len(got) != 0 {
		t.Fatalf("clean config: %v %v", got, err)
	}
}

// The Match block is the case that matters: a ForceCommand there overrides the
// certificate's force-command for those accounts, and a drop-in is where Debian puts it.
func TestFindForceCommandFollowsIncludes(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	writeCfg(t, main, "Include "+dir+"/sub/*.conf\nForceCommand /usr/bin/global\n")
	writeCfg(t, filepath.Join(dir, "sub", "a.conf"), "Match Group ops\n\tForceCommand=/bin/echo hi\n")
	got, err := FindForceCommand(main)
	if err != nil {
		t.Fatal(err)
	}
	// Findings follow the reading order: the Include line comes before the global ForceCommand.
	if len(got) != 2 {
		t.Fatalf("want 2 findings (Match in include + global), got %+v", got)
	}
	if !got[0].InMatch || filepath.Base(got[0].File) != "a.conf" || got[0].Line != 2 {
		t.Errorf("match finding: %+v", got[0])
	}
	if got[1].InMatch || got[1].Line != 2 || filepath.Base(got[1].File) != "sshd_config" {
		t.Errorf("global finding: %+v", got[1])
	}
}

func TestFindForceCommandSelfIncludeTerminates(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	writeCfg(t, main, "Include "+main+"\n")
	if got, err := FindForceCommand(main); err != nil || len(got) != 0 {
		t.Fatalf("self include: %v %v", got, err)
	}
}

func TestFindForceCommandMissingFileIsError(t *testing.T) {
	if _, err := FindForceCommand(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a missing configuration must not read as clean")
	}
}

// sshd resolves a relative Include against /etc/ssh, not against the including file's directory.
func TestRelativeIncludeIsReadFromSSHDBase(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "etc-ssh")
	writeCfg(t, filepath.Join(base, "sub", "good.conf"), "ForceCommand /bin/base\n")
	writeCfg(t, filepath.Join(dir, "elsewhere", "sub", "bad.conf"), "ForceCommand /bin/elsewhere\n")
	main := filepath.Join(dir, "elsewhere", "sshd_config")
	writeCfg(t, main, "Include sub/*.conf\n")
	ds, err := scanSSHD(main, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 1 || filepath.Base(ds[0].file) != "good.conf" {
		t.Fatalf("relative Include must come from the sshd base: %+v", ds)
	}
}

// A Match inside an included file ends with that file; an Include inside a Match block keeps the scope.
func TestMatchScopeFollowsSSHD(t *testing.T) {
	dir := t.TempDir()
	writeCfg(t, filepath.Join(dir, "inner.conf"), "ForceCommand /bin/inner\n")
	main := filepath.Join(dir, "sshd_config")
	writeCfg(t, main, "Match User deploy\nInclude "+dir+"/inner.conf\n")
	got, err := FindForceCommand(main)
	if err != nil || len(got) != 1 || !got[0].InMatch {
		t.Fatalf("include inside Match must keep the scope: %+v %v", got, err)
	}

	writeCfg(t, filepath.Join(dir, "match.conf"), "Match User other\nX11Forwarding no\n")
	writeCfg(t, main, "Include "+dir+"/match.conf\nForceCommand /bin/after\n")
	got, err = FindForceCommand(main)
	if err != nil || len(got) != 1 || got[0].InMatch {
		t.Fatalf("a Match in an included file must not leak into the parent: %+v %v", got, err)
	}
}

func TestCheckSSHDTextOnlyFindsSettings(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	writeCfg(t, cfg, "PermitUserRC yes\nPermitUserEnvironment yes\nAcceptEnv LANG LC_* TERM\n")
	res, err := CheckSSHD(cfg, []string{"deploy"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Without sshd -T the defaults are not known: only the explicit settings are reported.
	if len(res.Issues) != 3 {
		t.Fatalf("want permituserrc, permituserenvironment, acceptenv TERM: %+v", res.Issues)
	}
	if len(res.Notes) == 0 {
		t.Fatal("a text-only check must say that defaults are not checked")
	}
}

func TestCheckSSHDCleanConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	writeCfg(t, cfg, "PasswordAuthentication no\nAcceptEnv LANG LC_*\nPermitUserRC no\n")
	res, err := CheckSSHD(cfg, nil, nil)
	if err != nil || len(res.Issues) != 0 {
		t.Fatalf("clean: %+v %v", res, err)
	}
}

// With sshd -T the effective values count, the defaults included (PermitUserRC is yes unless set).
func TestCheckSSHDUsesEffectiveValues(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	writeCfg(t, cfg, "PasswordAuthentication no\n")
	eff := func(_, account string) (string, error) {
		switch account {
		case "deploy":
			return "permituserrc yes\npermituserenvironment no\nforcecommand none\nacceptenv LANG\nacceptenv LC_*\n", nil
		case "ops":
			return "permituserrc yes\nacceptenv TERM\n", nil
		}
		return "", nil
	}
	res, err := CheckSSHD(cfg, []string{"deploy", "ops"}, eff)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Issues) != 2 {
		t.Fatalf("want permituserrc (deploy,ops) and acceptenv TERM (ops): %+v", res.Issues)
	}
	if res.Issues[0].Where != "sshd -T user=deploy,ops" || res.Issues[0].Text != "permituserrc yes" {
		t.Errorf("permituserrc issue: %+v", res.Issues[0])
	}
	if res.Issues[1].Where != "sshd -T user=ops" || res.Issues[1].Text != "acceptenv TERM" {
		t.Errorf("acceptenv issue: %+v", res.Issues[1])
	}
}

// A ForceCommand found in the text is reported once, with its file and line, not again from sshd -T.
func TestCheckSSHDForceCommandReportedOnce(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	writeCfg(t, cfg, "Match User deploy\n  ForceCommand /bin/echo\n")
	eff := func(_, _ string) (string, error) { return "forcecommand /bin/echo\npermituserrc no\n", nil }
	res, err := CheckSSHD(cfg, []string{"deploy"}, eff)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Issues) != 1 || !strings.Contains(res.Issues[0].Where, "Match block") {
		t.Fatalf("issues: %+v", res.Issues)
	}
}

// When sshd -T fails, the check falls back to the text and says so.
func TestCheckSSHDFallsBackWhenSSHDFails(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	writeCfg(t, cfg, "PermitUserRC yes\n")
	eff := func(_, _ string) (string, error) { return "", errors.New("no hostkeys available") }
	res, err := CheckSSHD(cfg, []string{"deploy"}, eff)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Issues) != 1 || len(res.Notes) == 0 || !strings.Contains(res.Notes[0], "did not run") {
		t.Fatalf("fallback: %+v", res)
	}
}

func TestEffectiveIssuesIgnoresDefaults(t *testing.T) {
	out := "permituserenvironment no\npermituserrc no\nforcecommand none\nacceptenv LANG\nacceptenv LC_*\nport 22\n"
	if got := effectiveIssues(out); len(got) != 0 {
		t.Fatalf("defaults and locale variables are not issues: %v", got)
	}
}
