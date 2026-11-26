package agent

import (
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
// touches the network itself: Servers comes from the local cache and the Admin
// lookups are callbacks supplied by the CLI (cache or a short-timeout call);
// nil callbacks simply yield no suggestions.
type CompleteData struct {
	Servers      []api.MyServer
	Now          time.Time
	AdminServers func() []api.ServerResponse
	AdminDevices func() []api.DeviceResponse
	AdminGrants  func() []api.GrantResponse
	AdminUsers   func() []api.UserSummary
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

	ctx := &completer{d: d, seen: seen, pos: pos}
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
			out = append(out, Candidate{"--help", "Xem trợ giúp"})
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
	d    CompleteData
	seen map[string][]string
	pos  []string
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
	case ArgAdminServer:
		if c.d.AdminServers != nil {
			for _, s := range c.d.AdminServers() {
				add(s.Name, cleanShort(s.Env+" "+s.Hostname, 60))
			}
		}
	case ArgAdminAccount:
		name := ""
		if v := c.seen["server"]; len(v) > 0 {
			name = v[len(v)-1]
		} else if len(c.pos) > 0 {
			name = c.pos[0]
		}
		if c.d.AdminServers != nil && name != "" {
			for _, s := range c.d.AdminServers() {
				if s.Name == name {
					for _, a := range s.Accounts {
						add(a, "")
					}
				}
			}
		}
	case ArgDevicePending, ArgDeviceActive, ArgDeviceAny:
		if c.d.AdminDevices != nil {
			for _, dv := range c.d.AdminDevices() {
				if (kind == ArgDevicePending && dv.Status != "pending") || (kind == ArgDeviceActive && dv.Status == "revoked") {
					continue
				}
				add(dv.ID, cleanShort(dv.OwnerUsername+" · "+dv.Name+" · "+dv.Status, 60))
			}
		}
	case ArgGrantID:
		if c.d.AdminGrants != nil {
			for _, g := range c.d.AdminGrants() {
				add(g.ID, cleanShort(g.Principal+" ← "+g.SubjectType+":"+g.Subject, 60))
			}
		}
	case ArgUsername:
		if c.d.AdminUsers != nil {
			for _, u := range c.d.AdminUsers() {
				add(u.Username, "")
			}
		}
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
			if s.Name == srv {
				for _, a := range UsableAccounts(s, now) {
					add(srv+api.PrincipalSeparator+a.Account, accountDesc(a))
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
		return "cần MFA"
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
