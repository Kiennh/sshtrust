package agent

import (
	"github.com/evgcorp/sshtrust/internal/i18n"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/evgcorp/sshtrust/internal/api"
)

// Candidate is one completion suggestion.
type Candidate struct {
	Value string
	Desc  string
}

// CompleteData is everything the completion engine may look at. It never
// touches the network itself: Servers comes from the local cache.
type CompleteData struct {
	Servers []api.MyServer
	Now     time.Time
}

// NextWordMarker may be passed as the first argument of `__complete` to say
// that the cursor is after a space (an empty current word); PowerShell drops
// empty arguments when calling native programs, so it needs this.
const NextWordMarker = "--next"

// Complete returns suggestions for the word being typed. args are the words
// after the program name, the last one being the (possibly empty) current
// word. Candidates are already filtered by the current word's prefix, so shell
// scripts do not have to.
func Complete(root *CmdSpec, args []string, d CompleteData) []Candidate {
	if len(args) > 0 && args[0] == NextWordMarker {
		args = append(append([]string(nil), args[1:]...), "")
	}
	if len(args) == 0 {
		args = []string{""}
	}
	cur, words := args[len(args)-1], args[:len(args)-1]
	spec, _, rest, _ := Resolve(root, words)

	seen := map[string][]string{}
	var pending *FlagSpec
	var pos []string
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if w == "--" {
			return nil // arguments for ssh itself: nothing to suggest
		}
		if !strings.HasPrefix(w, "-") || w == "-" {
			pos = append(pos, w)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(w, "-"), "=")
		var f *FlagSpec
		if strings.HasPrefix(w, "--") {
			f = spec.flag(name)
		} else {
			f = spec.shortFlag(name)
		}
		switch {
		case f == nil:
		case !f.Takes:
			seen[f.Name] = append(seen[f.Name], "true")
		case hasVal:
			seen[f.Name] = append(seen[f.Name], val)
		case i+1 < len(rest):
			i++
			seen[f.Name] = append(seen[f.Name], rest[i])
		default:
			pending = f
		}
	}

	ctx := &completer{d: d}
	switch {
	case pending != nil:
		return ctx.values(pending.Value, pending.Enum, cur, "")
	case strings.HasPrefix(cur, "--") && strings.Contains(cur, "="):
		name, _, _ := strings.Cut(cur[2:], "=")
		if f := spec.flag(name); f != nil && f.Takes {
			return ctx.values(f.Value, f.Enum, cur[len("--"+name+"="):], "--"+name+"=")
		}
		return nil
	case strings.HasPrefix(cur, "-"):
		var out []Candidate
		for _, f := range spec.Flags {
			if _, used := seen[f.Name]; used && !f.Multi {
				continue
			}
			if long := "--" + f.Name; strings.HasPrefix(long, cur) {
				out = append(out, Candidate{long, f.Desc})
			}
		}
		if strings.HasPrefix("--help", cur) && len(cur) > 1 {
			out = append(out, Candidate{"--help", i18n.T("agent.complete_help")})
		}
		return out
	}
	if len(spec.Subs) > 0 && len(pos) == 0 {
		var out []Candidate
		for _, s := range spec.Subs {
			if !s.Hidden && strings.HasPrefix(s.Name, cur) {
				out = append(out, Candidate{s.Name, s.Desc})
			}
		}
		return out
	}
	kind, ok := ArgFree, false
	switch {
	case len(pos) < len(spec.Args):
		kind, ok = spec.Args[len(pos)], true
	case spec.Variadic && len(spec.Args) > 0:
		kind, ok = spec.Args[len(spec.Args)-1], true
	}
	if !ok {
		return nil
	}
	return ctx.values(kind, nil, cur, "")
}

type completer struct {
	d CompleteData
}

func (c *completer) values(kind ArgKind, enum []string, cur, prefix string) []Candidate {
	var out []Candidate
	add := func(v, desc string) {
		if strings.HasPrefix(strings.ToLower(v), strings.ToLower(cur)) {
			out = append(out, Candidate{prefix + v, desc})
		}
	}
	if len(enum) > 0 {
		for _, e := range enum {
			add(e, "")
		}
		return out
	}
	now := c.d.Now
	if now.IsZero() {
		now = time.Now()
	}
	switch kind {
	case ArgShell:
		for _, s := range []string{"bash", "zsh", "fish", "powershell"} {
			add(s, "")
		}
	case ArgServer:
		for _, s := range c.d.Servers {
			if api.ServerNameRe.MatchString(s.Name) {
				add(s.Name, serverDesc(s))
			}
		}
	case ArgServerAccount, ArgTarget:
		out = c.target(kind, cur, prefix, now)
	}
	return out
}

// target completes `server[:account]` and `[account@]server`.
func (c *completer) target(kind ArgKind, cur, prefix string, now time.Time) []Candidate {
	var out []Candidate
	add := func(v, desc string) {
		if strings.HasPrefix(v, cur) {
			out = append(out, Candidate{prefix + v, desc})
		}
	}
	if srv, _, ok := strings.Cut(cur, api.PrincipalSeparator); ok {
		for _, s := range c.d.Servers {
			if s.Name == srv && api.ServerNameRe.MatchString(s.Name) {
				for _, a := range UsableAccounts(s, now) {
					// Same filter as the exact-name branch below: the candidate ends up
					// in a shell script, so only validated account names may pass.
					if api.AccountRe.MatchString(a.Account) {
						add(srv+api.PrincipalSeparator+a.Account, accountDesc(a))
					}
				}
			}
		}
		return out
	}
	if acct, _, ok := strings.Cut(cur, "@"); ok && kind == ArgTarget {
		for _, s := range c.d.Servers {
			for _, a := range UsableAccounts(s, now) {
				if a.Account == acct && api.ServerNameRe.MatchString(s.Name) {
					add(acct+"@"+s.Name, serverDesc(s))
				}
			}
		}
		return out
	}
	for _, s := range c.d.Servers {
		if !api.ServerNameRe.MatchString(s.Name) {
			continue
		}
		add(s.Name, serverDesc(s))
		if s.Name == cur { // exact name: show the account forms too
			for _, a := range UsableAccounts(s, now) {
				if api.AccountRe.MatchString(a.Account) {
					add(s.Name+api.PrincipalSeparator+a.Account, accountDesc(a))
				}
			}
		}
	}
	return out
}

func serverDesc(s api.MyServer) string {
	d := strings.ToUpper(Clean(s.Env)) + " " + Clean(s.Hostname)
	if s.Description != "" {
		d += " — " + Clean(s.Description)
	}
	return cleanShort(d, 70)
}

func accountDesc(a api.MyAccount) string {
	if a.Sensitive {
		return i18n.T("agent.complete_needs_mfa")
	}
	return ""
}

// cleanShort sanitizes s and cuts it to at most n runes (descriptions are
// shown by shells on one line and must not carry control characters).
func cleanShort(s string, n int) string {
	s = strings.Join(strings.Fields(Clean(s)), " ")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
