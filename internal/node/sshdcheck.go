package node

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// sshdConfigBase is where sshd resolves a relative Include pattern, whichever
// file holds the Include (sshd_config(5)). Checked against sshd 10.x: a relative
// pattern is not read from the including file's directory.
const sshdConfigBase = "/etc/ssh"

// ForceCommandFinding is one ForceCommand directive in the sshd configuration.
// sshd's own ForceCommand overrides the force-command carried by a certificate,
// so with one present the workload profiles (exec) are not what runs.
type ForceCommandFinding struct {
	File    string
	Line    int
	InMatch bool   // after a Match line, which is the usual place for it
	Text    string // the directive as written, trimmed
}

const maxIncludeDepth = 8

// sshdDirective is one directive read from the configuration files.
type sshdDirective struct {
	file    string
	line    int
	inMatch bool   // the directive is in a Match block (as sshd scopes it)
	key     string // lower-cased keyword
	val     string
	text    string // the line as written, trimmed
}

// FindForceCommand reads the sshd configuration at path and every file it
// Includes. Any unreadable file is an error: a check that cannot see the whole
// configuration must not report "clean".
func FindForceCommand(path string) ([]ForceCommandFinding, error) {
	ds, err := scanSSHD(path, sshdConfigBase)
	if err != nil {
		return nil, err
	}
	var out []ForceCommandFinding
	for _, d := range ds {
		if d.key == "forcecommand" && !isNone(d.val) {
			out = append(out, ForceCommandFinding{File: d.file, Line: d.line, InMatch: d.inMatch, Text: d.text})
		}
	}
	return out, nil
}

// scanSSHD returns every directive of path and of the files it Includes, in
// reading order. A relative Include pattern is taken from base (sshdConfigBase in
// production). Match scope follows sshd: a Match inside an included file ends with
// that file, and an Include inside a Match block is read in the same scope.
func scanSSHD(path, base string) ([]sshdDirective, error) {
	var out []sshdDirective
	seen := map[string]bool{} // file + scope: a self-include ends here
	var walk func(file string, depth int, inMatch bool) error
	walk = func(file string, depth int, inMatch bool) error {
		if depth > maxIncludeDepth {
			return fmt.Errorf("%s: Include nested deeper than %d", file, maxIncludeDepth)
		}
		abs, err := filepath.Abs(file)
		if err != nil {
			return err
		}
		key := fmt.Sprintf("%s|%t", abs, inMatch)
		if seen[key] {
			return nil
		}
		seen[key] = true
		b, err := os.ReadFile(abs)
		if err != nil {
			return err
		}
		// A Match here applies to the rest of this file only; the caller's scope is restored on return.
		scope := inMatch
		for i, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, val := splitDirective(line)
			key = strings.ToLower(key)
			if key == "match" {
				scope = true
				continue
			}
			if key == "include" {
				for _, pat := range strings.Fields(val) {
					pat = strings.Trim(pat, `"`)
					if !filepath.IsAbs(pat) {
						pat = filepath.Join(base, pat)
					}
					matches, err := filepath.Glob(pat)
					if err != nil {
						return fmt.Errorf("%s: bad Include pattern: %w", abs, err)
					}
					for _, m := range matches {
						if err := walk(m, depth+1, scope); err != nil {
							return err
						}
					}
				}
				continue
			}
			out = append(out, sshdDirective{file: abs, line: i + 1, inMatch: scope, key: key, val: val, text: line})
		}
		return nil
	}
	if err := walk(path, 0, false); err != nil {
		return nil, err
	}
	return out, nil
}

// SSHDIssue is one setting that conflicts with workload access.
type SSHDIssue struct {
	Where string // "file:line" with the Match block, or "sshd -T user=NAME[,NAME]"
	Text  string // the setting as written or as sshd prints it
	Why   string // what it does to workload access
}

// SSHDCheck is the outcome of CheckSSHD.
type SSHDCheck struct {
	Issues []SSHDIssue
	Notes  []string // what could not be checked, and why
}

// EffectiveFunc runs `sshd -T` for one account and returns its output
// (the effective configuration of a connection by that account).
type EffectiveFunc func(cfg, account string) (string, error)

// CheckSSHD finds the settings that defeat workload access: a ForceCommand
// (it overrides the certificate's force-command), PermitUserRC and
// PermitUserEnvironment yes (code or variables from the account's home before the
// forced command), and AcceptEnv of anything but the locale. With an effective
// function, the values for each account are the ones sshd computes (the defaults
// included); without one, or when it fails, only the text of the files is read.
func CheckSSHD(cfg string, accounts []string, effective EffectiveFunc) (SSHDCheck, error) {
	var res SSHDCheck
	ds, err := scanSSHD(cfg, sshdConfigBase)
	if err != nil {
		return res, err
	}
	seen := map[string]bool{}
	add := func(where, text, why string) {
		k := where + "\x00" + text
		if !seen[k] {
			seen[k] = true
			res.Issues = append(res.Issues, SSHDIssue{Where: where, Text: text, Why: why})
		}
	}
	for _, d := range ds {
		where := fmt.Sprintf("%s:%d", d.file, d.line)
		if d.inMatch {
			where += " (Match block)"
		}
		switch d.key {
		case "forcecommand":
			if !isNone(d.val) {
				add(where, d.text, whyForceCommand)
			}
		}
	}

	useText := true
	if effective != nil && len(accounts) > 0 {
		useText = false
		perAccount := map[string][]string{} // "key value" -> accounts
		var order []string
		for _, acct := range accounts {
			out, err := effective(cfg, acct)
			if err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("sshd -T did not run for %s (%v): checked the text of the files only, defaults not included", acct, err))
				useText = true
				break
			}
			for _, kv := range effectiveIssues(out) {
				if _, ok := perAccount[kv]; !ok {
					order = append(order, kv)
				}
				perAccount[kv] = append(perAccount[kv], acct)
			}
		}
		if !useText {
			for _, kv := range order {
				who := strings.Join(perAccount[kv], ",")
				key, val, _ := strings.Cut(kv, " ")
				if key == "forcecommand" {
					// Reported by the text scan above with its file and line; sshd -T adds nothing new.
					if hasForceCommandIssue(res.Issues) {
						continue
					}
				}
				add("sshd -T user="+who, key+" "+val, whyFor(key))
			}
		}
	}
	if useText {
		res.Notes = append(res.Notes, "defaults are not checked without sshd -T (PermitUserRC is yes unless set to no)")
		for _, d := range ds {
			where := fmt.Sprintf("%s:%d", d.file, d.line)
			if d.inMatch {
				where += " (Match block)"
			}
			switch {
			case d.key == "permituserenvironment" && isYes(d.val):
				add(where, d.text, whyFor("permituserenvironment"))
			case d.key == "permituserrc" && isYes(d.val):
				add(where, d.text, whyFor("permituserrc"))
			case d.key == "acceptenv":
				for _, name := range strings.Fields(d.val) {
					if !localeEnv(name) {
						add(where, d.text, whyFor("acceptenv"))
					}
				}
			}
		}
	}
	return res, nil
}

const whyForceCommand = "overrides the force-command of workload certificates"

func whyFor(key string) string {
	switch key {
	case "forcecommand":
		return whyForceCommand
	case "permituserenvironment":
		return "lets the account's environment files set variables before the forced command"
	case "permituserrc":
		return "runs ~/.ssh/rc before the forced command, from the account's home"
	case "acceptenv":
		return "lets the client set variables in the profile's environment (only LANG and LC_* are safe)"
	}
	return ""
}

// hasForceCommandIssue reports whether the text scan already found a ForceCommand.
func hasForceCommandIssue(issues []SSHDIssue) bool {
	for _, i := range issues {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(i.Text)), "forcecommand") {
			return true
		}
	}
	return false
}

// effectiveIssues reads `sshd -T` output ("keyword value" per line) and returns
// the settings that conflict, as "key value" pairs.
func effectiveIssues(out string) []string {
	var found []string
	for _, line := range strings.Split(out, "\n") {
		key, val, _ := strings.Cut(strings.TrimSpace(line), " ")
		val = strings.TrimSpace(val)
		switch key {
		case "forcecommand":
			if !isNone(val) {
				found = append(found, key+" "+val)
			}
		case "permituserenvironment", "permituserrc":
			if isYes(val) {
				found = append(found, key+" yes")
			}
		case "acceptenv":
			if !localeEnv(val) {
				found = append(found, key+" "+val)
			}
		}
	}
	return found
}

// localeEnv reports whether an AcceptEnv name is a locale variable: LANG or LC_*.
func localeEnv(name string) bool {
	return name == "LANG" || strings.HasPrefix(name, "LC_")
}

func isYes(v string) bool  { return strings.EqualFold(strings.TrimSpace(v), "yes") }
func isNone(v string) bool { t := strings.TrimSpace(v); return t == "" || strings.EqualFold(t, "none") }

// SSHDBinary returns the sshd to run for `sshd -T`, or "" when there is none.
func SSHDBinary() string {
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	if _, err := os.Stat("/usr/sbin/sshd"); err == nil {
		return "/usr/sbin/sshd"
	}
	return ""
}

// SSHDEffective runs `sshd -T -f cfg -C user=ACCOUNT,...` with the given sshd binary.
func SSHDEffective(bin string) EffectiveFunc {
	return func(cfg, account string) (string, error) {
		var stderr bytes.Buffer
		cmd := exec.Command(bin, "-T", "-f", cfg, "-C", "user="+account+",host=localhost,addr=127.0.0.1")
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return string(out), nil
	}
}

// splitDirective splits "Keyword value" or "Keyword=value" (sshd accepts both).
func splitDirective(line string) (string, string) {
	i := strings.IndexFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '=' })
	if i < 0 {
		return line, ""
	}
	return line[:i], strings.TrimLeft(line[i:], " \t=")
}
