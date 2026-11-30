package main

// The commands that read every CA together (servers, connect, ssh, sync-config,
// the completion cache and the background refresh). Each CA is one app of the
// fleet; the root app holds the list in a.fleet.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// members is the list of CAs a command works on: the fleet when one is set,
// else the app alone (single-CA use and the tests).
func (a *app) members() []*app {
	if len(a.fleet) > 0 {
		return a.fleet
	}
	return []*app{a}
}

// openAll returns one app per profile, each one knowing the other profiles.
func openAll(home string, pf *profileFile, profs []profile, out, errw io.Writer) ([]*app, error) {
	apps := make([]*app, 0, len(profs))
	for _, p := range profs {
		a, err := openProfile(home, p, out, errw)
		if err != nil {
			return nil, err
		}
		a.setPeers(pf)
		apps = append(apps, a)
	}
	return apps, nil
}

// fleetSet is the servers one CA lists for this user.
type fleetSet struct {
	app     *app
	servers []api.MyServer
}

// owned is a server with the CA that listed it. Servers of different CAs may
// share a name, so the name alone does not identify one.
type owned struct {
	app *app
	srv api.MyServer
}

// loadFleet loads the servers of every member, in parallel. Each CA writes to
// its own buffers, replayed afterwards in member order (prefixed with the CA's
// name when there are several), so that nothing interleaves. With one CA its
// error is the command's error, as before. With several, a CA that fails is
// reported and left out; the command fails only when every CA failed.
func (a *app) loadFleet(ctx context.Context, refresh bool) ([]fleetSet, error) {
	members := a.members()
	multi := len(members) > 1
	rootErr := a.errw // the failures of all the CAs are reported here
	type result struct {
		servers         []api.MyServer
		err             error
		out, errw       bytes.Buffer
		origO, origE    io.Writer
		origInteractive func() bool
	}
	res := make([]result, len(members))
	for i, m := range members {
		r := &res[i]
		r.origO, r.origE, r.origInteractive = m.out, m.errw, m.interactive
		m.out, m.errw = &r.out, &r.errw
		m.interactive = func() bool { return false } // a prompt would race with the others
	}
	var wg sync.WaitGroup
	for i, m := range members {
		wg.Add(1)
		go func(r *result, m *app) {
			defer wg.Done()
			r.servers, r.err = m.loadServers(ctx, refresh)
		}(&res[i], m)
	}
	wg.Wait()

	var sets []fleetSet
	var firstErr error
	for i, m := range members {
		r := &res[i]
		m.out, m.errw, m.interactive = r.origO, r.origE, r.origInteractive
		prefix := ""
		if multi {
			prefix = "[" + agent.Clean(m.name) + "] "
		}
		writePrefixed(r.origO, r.out.String(), prefix)
		writePrefixed(r.origE, r.errw.String(), prefix)
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			if multi {
				fmt.Fprintf(rootErr, "%slỗi: %s\n", prefix, agent.CleanLines(agent.Explain(r.err)))
			}
			continue
		}
		sets = append(sets, fleetSet{app: m, servers: r.servers})
	}
	if len(sets) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return sets, nil
}

// writePrefixed writes text line by line; each line starts with prefix.
func writePrefixed(w io.Writer, text, prefix string) {
	for _, l := range strings.SplitAfter(text, "\n") {
		if l == "" {
			continue
		}
		io.WriteString(w, prefix+l)
	}
}

// fleetTotal is the number of servers over all the sets.
func fleetTotal(sets []fleetSet) int {
	n := 0
	for _, s := range sets {
		n += len(s.servers)
	}
	return n
}

// flatten lists every server with its CA, in member order.
func flatten(sets []fleetSet) []owned {
	var out []owned
	for _, s := range sets {
		for _, srv := range s.servers {
			out = append(out, owned{app: s.app, srv: srv})
		}
	}
	return out
}

// matchFleet is agent.MatchServers over several CAs: the best tier that any
// CA has wins, and every CA's matches of that tier are returned.
func matchFleet(sets []fleetSet, q string) []owned {
	best := agent.MatchNone
	var out []owned
	for _, s := range sets {
		tier, ms := agent.MatchServers(s.servers, q)
		if tier == agent.MatchNone {
			continue
		}
		if best == agent.MatchNone || tier < best {
			best, out = tier, nil
		}
		if tier == best {
			for _, m := range ms {
				out = append(out, owned{app: s.app, srv: m})
			}
		}
	}
	return out
}

// matchTypedFleet is matchTyped over several CAs: the ssh_config alias is
// accepted in place of the plain name.
func matchTypedFleet(sets []fleetSet, q string) []owned {
	if m := matchFleet(sets, q); len(m) > 0 {
		return m
	}
	if stripped := agent.StripAlias(q); stripped != q {
		return matchFleet(sets, stripped)
	}
	return nil
}

// ownedNames lists matches for an error message: "name (CA)" when several CAs
// are in play.
func ownedNames(m []owned, multi bool) string {
	names := make([]string, len(m))
	for i, o := range m {
		names[i] = agent.Clean(o.srv.Name)
		if multi && o.app.name != "" {
			names[i] += " (" + agent.Clean(o.app.name) + ")"
		}
	}
	return strings.Join(names, ", ")
}

// chooseFleetTarget is chooseTarget over several CAs: one server and one
// account. The CA of the chosen server comes back with it.
func (a *app) chooseFleetTarget(sets []fleetSet, target string) (owned, string, error) {
	now := a.now()
	multi := len(sets) > 1
	var t agent.Target
	if target != "" {
		var err error
		if t, err = agent.ParseTarget(target); err != nil {
			return owned{}, "", errUsage{err.Error()}
		}
	}
	var o owned
	switch {
	case target == "":
		all := flatten(sets)
		i, err := a.pick("Chọn server", fleetItems(all, now, multi), "")
		if err != nil {
			return o, "", err
		}
		o = all[i]
	default:
		m := matchTypedFleet(sets, t.Server)
		switch len(m) {
		case 0:
			return o, "", fmt.Errorf("không tìm thấy server %q trong danh sách của bạn (xem `sshtrust servers`)", agent.Clean(t.Server))
		case 1:
			o = m[0]
		default:
			if !a.interactive() {
				hint := ""
				if multi {
					hint = " — chọn CA bằng --ca <tên>"
				}
				return o, "", fmt.Errorf("%q khớp nhiều server: %s%s", agent.Clean(t.Server), ownedNames(m, multi), hint)
			}
			fmt.Fprintf(a.errw, "%q khớp %d server, hãy chọn:\n", agent.Clean(t.Server), len(m))
			i, err := a.pick("Chọn server", fleetItems(m, now, multi), "")
			if err != nil {
				return o, "", err
			}
			o = m[i]
		}
	}
	acc, err := agent.PickAccount(o.srv, t.Account, now)
	if errors.Is(err, agent.ErrNeedAccountChoice) {
		if !a.interactive() {
			return o, "", fmt.Errorf("server %s có nhiều account (%s) — chỉ rõ bằng `sshtrust ssh <account>@%s`",
				agent.Clean(o.srv.Name), accountNames(o.srv, now), agent.Clean(o.srv.Name))
		}
		accs := agent.UsableAccounts(o.srv, now)
		i, perr := a.pick("Chọn account trên "+agent.Clean(o.srv.Name), accountItems(o.srv, accs, now), "")
		if perr != nil {
			return o, "", perr
		}
		acc = accs[i]
		err = nil
	}
	if err != nil {
		return o, "", err
	}
	return o, acc.Account, nil
}

// fleetItems are the picker rows over several CAs: each row shows its CA.
func fleetItems(list []owned, now time.Time, multi bool) []agent.PickItem {
	srvs := make([]api.MyServer, len(list))
	for i, o := range list {
		srvs[i] = o.srv
	}
	items := serverItems(srvs, now)
	if multi {
		for i, o := range list {
			if o.app.name == "" {
				continue
			}
			items[i].Detail = "CA " + agent.Clean(o.app.name) + " · " + items[i].Detail
			items[i].Search += " " + o.app.name
		}
	}
	return items
}

// refreshAll is the hidden `__refresh` over every profile: each CA refreshes its
// caches in its own goroutine, quietly.
func (a *app) refreshAll() {
	var wg sync.WaitGroup
	for _, m := range a.members() {
		wg.Add(1)
		go func(m *app) {
			defer wg.Done()
			m.cmdRefresh()
		}(m)
	}
	wg.Wait()
}
