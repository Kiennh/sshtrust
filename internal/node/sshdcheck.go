package node

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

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

// FindForceCommand reads the sshd configuration at path and every file it
// Includes (glob patterns; a relative pattern is taken from the directory of the
// file that includes it, as sshd does for /etc/ssh). Any unreadable file is an
// error: a check that cannot see the whole configuration must not report "clean".
func FindForceCommand(path string) ([]ForceCommandFinding, error) {
	var out []ForceCommandFinding
	seen := map[string]bool{}
	var walk func(file string, depth int) error
	walk = func(file string, depth int) error {
		if depth > maxIncludeDepth {
			return fmt.Errorf("%s: Include nested deeper than %d", file, maxIncludeDepth)
		}
		abs, err := filepath.Abs(file)
		if err != nil {
			return err
		}
		if seen[abs] {
			return nil
		}
		seen[abs] = true
		b, err := os.ReadFile(abs)
		if err != nil {
			return err
		}
		inMatch := false
		for i, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, val := splitDirective(line)
			switch strings.ToLower(key) {
			case "match":
				inMatch = true
			case "forcecommand":
				out = append(out, ForceCommandFinding{File: abs, Line: i + 1, InMatch: inMatch, Text: line})
			case "include":
				for _, pat := range strings.Fields(val) {
					pat = strings.Trim(pat, `"`)
					if !filepath.IsAbs(pat) {
						pat = filepath.Join(filepath.Dir(abs), pat)
					}
					matches, err := filepath.Glob(pat)
					if err != nil {
						return fmt.Errorf("%s: bad Include pattern: %w", abs, err)
					}
					for _, m := range matches {
						if err := walk(m, depth+1); err != nil {
							return err
						}
					}
				}
			}
		}
		return nil
	}
	if err := walk(path, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// splitDirective splits "Keyword value" or "Keyword=value" (sshd accepts both).
func splitDirective(line string) (string, string) {
	i := strings.IndexFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '=' })
	if i < 0 {
		return line, ""
	}
	return line[:i], strings.TrimLeft(line[i:], " \t=")
}
