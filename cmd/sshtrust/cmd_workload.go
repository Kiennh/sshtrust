package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// `sshtrust workload ...`: a CI job or an AI agent asks for SSH access with a
// platform token (docs/vi/dev/plans/agent-clients.md section 7). No user session
// is used: the token source is detected from the environment (agent/workload_token.go).
// Exit codes and --json error_code are the agent.WorkloadClass values.

// workloadNow is the clock of the workload commands (a.now when set).
func (a *app) workloadNow() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// workloadCA is the CA of the selected profile, for workload calls only.
func (a *app) workloadCA() (*agent.CAClient, error) {
	u, err := url.Parse(strings.TrimRight(a.cfg.CAURL, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, &agent.WorkloadErr{Class: agent.WorkloadFailed, Key: "wl.err.ca_https"}
	}
	return &agent.CAClient{BaseURL: strings.TrimRight(a.cfg.CAURL, "/"), HTTP: a.wlHTTP}, nil
}

// workloadToken resolves the platform token of this run (never printed).
func (a *app) workloadToken(ctx context.Context, p *agent.Parsed) (string, error) {
	src, err := agent.ResolveWorkloadSource(p.Str("source"), os.Getenv, a.wlHTTP)
	if err != nil {
		return "", err
	}
	return src.Get(ctx)
}

// finishWorkload prints the outcome of a workload command and returns its exit
// status (nil for 0). With --json, stdout holds one object: ok, exit_code and,
// unless ok, error_code and error, plus the command's own fields.
func (a *app) finishWorkload(asJSON bool, fields map[string]any, err error) error {
	class := agent.WorkloadOK
	msg := ""
	if err != nil {
		we := agent.ClassifyWorkloadError(err)
		class, msg = we.Class, we.Error()
	}
	code := int(class)
	if asJSON {
		out := map[string]any{"ok": class == agent.WorkloadOK, "exit_code": code}
		if class != agent.WorkloadOK {
			out["error_code"] = class.ErrorCode()
			out["error"] = agent.CleanLines(msg)
		}
		for k, v := range fields {
			out[k] = v
		}
		b, _ := json.Marshal(out)
		fmt.Fprintln(a.out, string(b))
	} else if msg != "" {
		if class == agent.WorkloadPending {
			fmt.Fprintln(a.errw, agent.CleanLines(msg))
		} else {
			fmt.Fprintln(a.errw, i18n.T("label.error"), agent.CleanLines(msg))
		}
	}
	if class == agent.WorkloadOK {
		return nil
	}
	return errExit(code)
}

// printWorkload writes the workload and its entries for people (text output).
func (a *app) printWorkload(w io.Writer, r *api.WorkloadResponse) {
	fmt.Fprintln(w, agent.WorkloadText("wl.out.workload",
		agent.Clean(r.Name), agent.Clean(r.Kind), agent.WorkloadStatusWord(r.Status)))
	if len(r.Access) == 0 {
		fmt.Fprintln(w, agent.WorkloadText("wl.out.no_entries"))
	}
	for _, e := range r.Access {
		fmt.Fprintln(w, "  - "+agent.WorkloadAccessSummary(e))
	}
}

// workloadUsage is a command-line mistake of the workload commands (exit 2).
func workloadUsage(key string, args ...string) *agent.WorkloadErr {
	return &agent.WorkloadErr{Class: agent.WorkloadUsage, Key: key, Args: args}
}

func (a *app) cmdWorkloadEnroll(ctx context.Context, p *agent.Parsed) error {
	asJSON := p.Bool("json")
	name := p.Str("name")
	if name == "" {
		return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.usage_name"))
	}
	if !api.WorkloadNameRe.MatchString(name) {
		return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.bad_name", agent.Clean(name)))
	}
	kind := p.Str("kind")
	if kind == "" {
		kind = api.WorkloadKindCI
	}
	if kind != api.WorkloadKindCI && kind != api.WorkloadKindAgent {
		return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.usage_kind"))
	}
	var reqs []api.WorkloadAccessRequest
	for _, s := range p.List("request") {
		r, err := agent.ParseWorkloadRequest(s)
		if err != nil {
			return a.finishWorkload(asJSON, nil, err)
		}
		reqs = append(reqs, r)
	}
	ca, err := a.workloadCA()
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	tok, err := a.workloadToken(ctx, p)
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	resp, err := ca.WorkloadEnroll(ctx, tok, api.WorkloadEnrollRequest{
		Name: name, Kind: kind, Description: p.Str("description"), Owner: p.Str("owner"), Requests: reqs,
	})
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	if !asJSON {
		a.printWorkload(a.out, resp)
	}
	state := agent.CheckWorkloadState(resp, a.workloadNow())
	if !asJSON {
		if we := agent.ClassifyWorkloadError(state); we == nil {
			fmt.Fprintln(a.out, agent.WorkloadText("wl.out.active"))
		} else if we.Class == agent.WorkloadPending {
			fmt.Fprintln(a.out, agent.WorkloadText("wl.out.enrolled"))
		}
	}
	return a.finishWorkload(asJSON, map[string]any{"workload": resp}, state)
}

func (a *app) cmdWorkloadStatus(ctx context.Context, p *agent.Parsed) error {
	asJSON := p.Bool("json")
	ca, err := a.workloadCA()
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	tok, err := a.workloadToken(ctx, p)
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	resp, err := ca.WorkloadMe(ctx, tok)
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	now := a.workloadNow()
	fields := map[string]any{"workload": resp}
	var check error
	if access := p.Str("access"); access != "" {
		var entry *api.WorkloadAccessResponse
		entry, check = agent.CheckWorkloadAccess(resp, access, now)
		if entry != nil {
			fields["access_entry"] = entry
		}
	} else {
		check = agent.CheckWorkloadState(resp, now)
	}
	if !asJSON {
		a.printWorkload(a.out, resp)
		if access := p.Str("access"); access != "" && check == nil {
			fmt.Fprintln(a.out, agent.WorkloadText("wl.out.active"))
		}
	}
	return a.finishWorkload(asJSON, fields, check)
}

// cmdWorkloadCert asks for a certificate for one entry and server, then drops the
// key. It checks access and exit codes; nothing connects.
func (a *app) cmdWorkloadCert(ctx context.Context, p *agent.Parsed) error {
	asJSON := p.Bool("json")
	access := p.Str("access")
	if access == "" {
		return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.usage_access"))
	}
	if len(p.Pos) != 1 {
		return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.usage_server"))
	}
	server := p.Pos[0]
	entry, ca, tok, err := a.workloadPrecheck(ctx, p, access, server)
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	key, err := agent.NewWorkloadKey()
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	wc, err := ca.WorkloadSign(ctx, tok, key, access, []string{server}, a.workloadNow())
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	principals := wc.Cert.ValidPrincipals
	if !asJSON {
		fmt.Fprintln(a.out, agent.WorkloadText("wl.out.cert", agent.Clean(wc.KeyID),
			agent.Clean(strings.Join(principals, ",")), wc.Expires.Format(time.RFC3339)))
		fmt.Fprintln(a.out, agent.WorkloadText("wl.out.cert_discarded"))
	}
	return a.finishWorkload(asJSON, map[string]any{
		"access": entry.Name, "key_id": wc.KeyID, "principals": principals,
		"valid_until": wc.Expires.UTC().Format(time.RFC3339), "serial": strconv.FormatUint(wc.Serial, 10),
	}, nil)
}

// workloadPrecheck reads the workload from the CA and checks the entry and the
// server before anything is signed, so that a person gets the reason first.
func (a *app) workloadPrecheck(ctx context.Context, p *agent.Parsed, access, server string) (*api.WorkloadAccessResponse, *agent.CAClient, string, error) {
	ca, err := a.workloadCA()
	if err != nil {
		return nil, nil, "", err
	}
	tok, err := a.workloadToken(ctx, p)
	if err != nil {
		return nil, nil, "", err
	}
	resp, err := ca.WorkloadMe(ctx, tok)
	if err != nil {
		return nil, nil, "", err
	}
	entry, err := agent.CheckWorkloadAccess(resp, access, a.workloadNow())
	if err != nil {
		return nil, nil, "", err
	}
	covered := false
	for _, s := range entry.Servers {
		if s.Name == server {
			covered = true
		}
	}
	if !covered {
		return nil, nil, "", &agent.WorkloadErr{Class: agent.WorkloadRequestError, Key: "wl.err.server_not_covered"}
	}
	return entry, ca, tok, nil
}

func (a *app) cmdWorkloadSSH(ctx context.Context, p *agent.Parsed) error {
	asJSON := p.Bool("json")
	access := p.Str("access")
	if access == "" {
		return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.usage_access"))
	}
	if len(p.Pos) != 1 {
		return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.usage_server"))
	}
	server := p.Pos[0]
	port := 22
	if s := p.Str("port"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return a.finishWorkload(asJSON, nil, workloadUsage("wl.err.bad_port", agent.Clean(s)))
		}
		port = n
	}
	host := p.Str("host")
	if host == "" {
		host = server
	}
	entry, ca, tok, err := a.workloadPrecheck(ctx, p, access, server)
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	sshPath, err := agent.FindSSH()
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	// With --json the remote command's output goes to stderr, so stdout keeps
	// exactly one JSON object.
	stdout := a.out
	if asJSON {
		stdout = a.errw
	}
	fmt.Fprintln(a.errw, agent.WorkloadText("wl.out.connecting",
		agent.Clean(entry.Account), agent.Clean(host), strconv.Itoa(port), agent.Clean(access)))
	res, err := agent.RunWorkloadSSH(ctx, ca, tok, agent.WorkloadSSHRun{
		Access: access, Server: server, Account: entry.Account, Host: host, Port: port,
		TTY: p.Bool("tty"), Command: p.Rest, SSHPath: sshPath,
		RevokedHostKeys: a.hostKRL.Refresh(ctx),
		Stdin:           os.Stdin, Stdout: stdout, Stderr: a.errw,
	}, a.workloadNow())
	if err != nil {
		return a.finishWorkload(asJSON, nil, err)
	}
	fields := map[string]any{"ssh_exit": res.SSHExit, "access": access, "server": server, "account": entry.Account}
	if res.Cert != nil {
		fields["key_id"] = res.Cert.KeyID
		fields["serial"] = strconv.FormatUint(res.Cert.Serial, 10)
		fields["valid_until"] = res.Cert.Expires.UTC().Format(time.RFC3339)
	}
	var sshErr error
	if res.SSHExit != 0 {
		sshErr = &agent.WorkloadErr{Class: agent.WorkloadSSHError, Key: "wl.err.ssh_exit", Args: []string{strconv.Itoa(res.SSHExit)}}
	}
	return a.finishWorkload(asJSON, fields, sshErr)
}

func (a *app) cmdWorkload(ctx context.Context, sub string, p *agent.Parsed) error {
	switch sub {
	case "enroll":
		return a.cmdWorkloadEnroll(ctx, p)
	case "status":
		return a.cmdWorkloadStatus(ctx, p)
	case "cert":
		return a.cmdWorkloadCert(ctx, p)
	case "ssh":
		return a.cmdWorkloadSSH(ctx, p)
	}
	return fmt.Errorf(i18n.T("cli.not_installed"), "workload "+sub)
}
