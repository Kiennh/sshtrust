package main

import (
	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// commandTree is the single source of truth for argument parsing, --help and
// shell completion. Handlers are looked up by command path in app.dispatch.
func commandTree() *agent.CmdSpec {
	root := &agent.CmdSpec{Subs: []agent.CmdSpec{
		{Name: "ssh", Desc: i18n.T("cmd.ssh.desc"),
			Usage: "[account@]server [--print] [-- ssh args]",
			Long:  i18n.T("cmd.ssh.long"),
			Args:  []agent.ArgKind{agent.ArgTarget},
			Flags: []agent.FlagSpec{
				{Name: "print", Desc: i18n.T("flag.print")},
				{Name: "refresh", Desc: i18n.T("flag.refresh_find")},
			}},
		{Name: "connect", Desc: i18n.T("cmd.connect.desc"),
			Long: i18n.T("cmd.connect.long"),
			Flags: []agent.FlagSpec{
				{Name: "print", Desc: i18n.T("flag.print")},
				{Name: "refresh", Desc: i18n.T("flag.refresh")},
			}},
		{Name: "servers", Desc: i18n.T("cmd.servers.desc"),
			Usage: i18n.T("cmd.servers.usage"),
			Long:  i18n.T("cmd.servers.long"),
			Args:  []agent.ArgKind{agent.ArgServer},
			Flags: []agent.FlagSpec{
				{Name: "json", Desc: i18n.T("flag.json")},
				{Name: "refresh", Desc: i18n.T("flag.refresh_cache")},
			}},
		{Name: "cert", Desc: i18n.T("cmd.cert.desc"),
			Usage: "[-s server[:account]]... [-p principal]...",
			Long:  i18n.T("cmd.cert.long"),
			Flags: []agent.FlagSpec{
				{Name: "server", Short: "s", Desc: i18n.T("flag.cert_server"), Takes: true, Meta: "SERVER[:ACCOUNT]", Value: agent.ArgServerAccount, Multi: true},
				{Name: "principal", Short: "p", Desc: i18n.T("flag.cert_principal"), Takes: true, Meta: "PRINCIPAL", Multi: true},
			}},
		{Name: "sync-config", Desc: i18n.T("cmd.sync_config.desc"),
			Long: i18n.T("cmd.sync_config.long"),
			Flags: []agent.FlagSpec{
				{Name: "install", Desc: i18n.T("flag.install")},
				{Name: "yes", Short: "y", Desc: i18n.T("flag.yes")},
				{Name: "refresh", Desc: i18n.T("flag.refresh")},
			}},
		{Name: "log", Desc: i18n.T("cmd.log.desc"),
			Flags: []agent.FlagSpec{
				{Name: "limit", Desc: i18n.T("flag.log_limit"), Takes: true, Meta: "N"},
				{Name: "since", Desc: i18n.T("flag.log_since"), Takes: true, Meta: "DURATION"},
				{Name: "json", Desc: i18n.T("flag.json_app")},
			}},
		{Name: "status", Desc: i18n.T("cmd.status.desc"),
			Flags: []agent.FlagSpec{{Name: "json", Desc: i18n.T("flag.json_status")}}},
		{Name: "login", Desc: i18n.T("cmd.login.desc"),
			Flags: []agent.FlagSpec{{Name: "device", Desc: i18n.T("flag.device_grant")}}},
		{Name: "enroll", Desc: i18n.T("cmd.enroll.desc"),
			Long: i18n.T("cmd.enroll.long"),
			Flags: []agent.FlagSpec{
				{Name: "name", Desc: i18n.T("flag.device_name"), Takes: true, Meta: "NAME"},
				{Name: "json", Desc: i18n.T("flag.json_device")},
			}},
		{Name: "unenroll", Desc: i18n.T("cmd.unenroll.desc"),
			Long: i18n.T("cmd.unenroll.long"),
			Flags: []agent.FlagSpec{
				{Name: "yes", Short: "y", Desc: i18n.T("flag.yes_no_terminal")},
				{Name: "local", Desc: i18n.T("flag.local_unenroll")},
			}},
		{Name: "logout", Desc: i18n.T("cmd.logout.desc"),
			Long: i18n.T("cmd.logout.long"),
			Flags: []agent.FlagSpec{
				{Name: "local", Desc: i18n.T("flag.local_logout")},
				{Name: "forget-device", Desc: i18n.T("flag.forget_device")},
			}},
		{Name: "completion", Desc: i18n.T("cmd.completion.desc"),
			Usage: "bash|zsh|fish|powershell", Long: agent.CompletionInstallHelp(),
			Args: []agent.ArgKind{agent.ArgShell}},
		{Name: "version", Desc: i18n.T("cmd.version.desc")},
		{Name: "__complete", Hidden: true, Variadic: true, Args: []agent.ArgKind{agent.ArgFree}},
		{Name: "__refresh", Hidden: true},
		caGroup,
		workloadGroupSpec(),
	}}
	for i := range root.Subs {
		if caScoped[root.Subs[i].Name] {
			root.Subs[i].Flags = append(root.Subs[i].Flags, caFlag)
		}
	}
	return root
}

// workloadGroup is `sshtrust workload ...` (cmd_workload.go). Every leaf takes
// --ca and --source; the texts are in the workload catalog of internal/agent.
// The texts are read when the tree is built, after the language is set.
func workloadGroupSpec() agent.CmdSpec {
	return agent.CmdSpec{Name: "workload", Desc: agent.WorkloadText("cmd.workload.desc"),
		Long: agent.WorkloadText("cmd.workload.long"),
		Subs: []agent.CmdSpec{
			{Name: "enroll", Desc: agent.WorkloadText("cmd.workload.enroll.desc"),
				Long: agent.WorkloadText("cmd.workload.enroll.long"),
				Flags: []agent.FlagSpec{
					{Name: "name", Desc: agent.WorkloadText("wl.flag.name"), Takes: true, Meta: "NAME"},
					{Name: "kind", Desc: agent.WorkloadText("wl.flag.kind"), Takes: true, Meta: "ci|agent", Enum: []string{"ci", "agent"}},
					{Name: "owner", Desc: agent.WorkloadText("wl.flag.owner"), Takes: true, Meta: "USER"},
					{Name: "description", Desc: agent.WorkloadText("wl.flag.description"), Takes: true, Meta: "TEXT"},
					{Name: "request", Desc: agent.WorkloadText("wl.flag.request"), Takes: true, Meta: "KEY=VALUE...", Multi: true},
					workloadSourceFlag, workloadJSONFlag, caFlag,
				}},
			{Name: "status", Desc: agent.WorkloadText("cmd.workload.status.desc"),
				Flags: []agent.FlagSpec{
					{Name: "access", Desc: agent.WorkloadText("wl.flag.access"), Takes: true, Meta: "NAME"},
					workloadSourceFlag, workloadJSONFlag, caFlag,
				}},
			{Name: "ssh", Desc: agent.WorkloadText("cmd.workload.ssh.desc"),
				Usage: "--access NAME [--host H] [--port N] SERVER [-- command...]",
				Long:  agent.WorkloadText("cmd.workload.ssh.long"),
				Args:  []agent.ArgKind{agent.ArgFree},
				Flags: []agent.FlagSpec{
					{Name: "access", Desc: agent.WorkloadText("wl.flag.access"), Takes: true, Meta: "NAME"},
					{Name: "host", Desc: agent.WorkloadText("wl.flag.host"), Takes: true, Meta: "HOST"},
					{Name: "port", Desc: agent.WorkloadText("wl.flag.port"), Takes: true, Meta: "N"},
					{Name: "tty", Desc: agent.WorkloadText("wl.flag.tty")},
					workloadSourceFlag, workloadJSONFlag, caFlag,
				}},
			{Name: "cert", Desc: agent.WorkloadText("cmd.workload.cert.desc"),
				Usage: "--access NAME SERVER",
				Long:  agent.WorkloadText("cmd.workload.cert.long"),
				Args:  []agent.ArgKind{agent.ArgFree},
				Flags: []agent.FlagSpec{
					{Name: "access", Desc: agent.WorkloadText("wl.flag.access"), Takes: true, Meta: "NAME"},
					workloadSourceFlag, workloadJSONFlag, caFlag,
				}},
		}}
}

var (
	workloadSourceFlag = agent.FlagSpec{Name: "source", Desc: agent.WorkloadText("wl.flag.source"), Takes: true, Meta: "auto|github|gitlab|file|keycloak",
		Enum: []string{"auto", "github", "gitlab", "file", "keycloak"}}
	workloadJSONFlag = agent.FlagSpec{Name: "json", Desc: agent.WorkloadText("wl.flag.json")}
)

// caFlag selects the CA a command acts on (profiles.go, cmd_ca.go).
var caFlag = agent.FlagSpec{Name: "ca", Desc: i18n.T("flag.ca"), Takes: true, Meta: "NAME|URL"}

// caScoped are the commands that take --ca: the ones that act on one CA, and the
// ones that read a chosen set of CAs (servers, ssh, connect).
var caScoped = map[string]bool{
	"ssh": true, "connect": true, "servers": true, "cert": true, "log": true, "status": true,
	"login": true, "enroll": true, "unenroll": true, "logout": true, "sync-config": true,
}

// caGroup is `sshtrust ca ...`.
var caGroup = agent.CmdSpec{Name: "ca", Desc: i18n.T("cmd.ca.desc"),
	Long: i18n.T("cmd.ca.long"),
	Subs: []agent.CmdSpec{
		{Name: "add", Desc: i18n.T("cmd.ca.add.desc"), Usage: "<ca_url> [--name NAME]", Args: []agent.ArgKind{agent.ArgFree},
			Long:  i18n.T("cmd.ca.add.long"),
			Flags: []agent.FlagSpec{{Name: "name", Desc: i18n.T("flag.profile_name"), Takes: true, Meta: "NAME"}}},
		{Name: "list", Desc: i18n.T("cmd.ca.list.desc"), Flags: []agent.FlagSpec{{Name: "json", Desc: i18n.T("flag.json")}}},
		{Name: "remove", Desc: i18n.T("cmd.ca.remove.desc"), Usage: "<name> [--local] [--yes]",
			Args: []agent.ArgKind{agent.ArgFree},
			Long: i18n.T("cmd.ca.remove.long"),
			Flags: []agent.FlagSpec{
				{Name: "local", Desc: i18n.T("flag.local_only")},
				{Name: "yes", Short: "y", Desc: i18n.T("flag.yes_no_terminal")},
			}},
		{Name: "default", Desc: i18n.T("cmd.ca.default.desc"), Usage: "<name>", Args: []agent.ArgKind{agent.ArgFree}},
	}}
