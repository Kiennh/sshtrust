package agent

import (
	"os/exec"
	"strings"
	"testing"
)

func TestCompletionScriptsMentionEveryCommand(t *testing.T) {
	tree := testTree()
	for _, shell := range CompletionShells {
		s, err := CompletionScript(shell, tree, "sshtrust")
		if err != nil {
			t.Fatalf("%s: %v", shell, err)
		}
		for _, c := range tree.Subs {
			has := strings.Contains(s, c.Name)
			if c.Hidden && has {
				t.Errorf("%s: hidden command %q leaked into the script", shell, c.Name)
			}
			if !c.Hidden && !has {
				t.Errorf("%s: script lacks command %q", shell, c.Name)
			}
		}
		if !strings.Contains(s, "__complete") {
			t.Errorf("%s: script must call the dynamic completer", shell)
		}
		if strings.Contains(s, "@PROG@") || strings.Contains(s, "@CMDS@") {
			t.Errorf("%s: unreplaced placeholder", shell)
		}
	}
	if _, err := CompletionScript("tcsh", tree, "sshtrust"); err == nil || !strings.Contains(err.Error(), "bash") {
		t.Fatalf("unknown shell must list the supported ones: %v", err)
	}
	if s, err := CompletionScript("pwsh", tree, "sshtrust"); err != nil || !strings.Contains(s, "Register-ArgumentCompleter") {
		t.Fatalf("pwsh alias: %v", err)
	}
}

func TestCompletionScriptShellSpecifics(t *testing.T) {
	tree := testTree()
	bash, _ := CompletionScript("bash", tree, "sshtrust")
	if !strings.Contains(bash, "COMP_WORDBREAKS") || !strings.Contains(bash, "complete -F _sshtrust_complete sshtrust") {
		t.Error("bash: must trim COMP_WORDBREAKS prefix (':' in server:account) and register")
	}
	zsh, _ := CompletionScript("zsh", tree, "sshtrust")
	if !strings.HasPrefix(zsh, "#compdef sshtrust") || !strings.Contains(zsh, `${v//:/\\:}`) {
		t.Error("zsh: #compdef header and ':' escaping for _describe")
	}
	fish, _ := CompletionScript("fish", tree, "sshtrust")
	if !strings.Contains(fish, "complete -c sshtrust -n '__fish_use_subcommand' -a 'ssh'") {
		t.Error("fish: static subcommands")
	}
	ps, _ := CompletionScript("powershell", tree, "sshtrust")
	if !strings.Contains(ps, "--next") || !strings.Contains(ps, "`t") {
		t.Error("powershell: empty-argument workaround and tab split")
	}
	// Quotes in descriptions cannot break out of the generated script.
	evil := &CmdSpec{Subs: []CmdSpec{{Name: "x", Desc: "it's `bad` $(id) \"q\""}}}
	for _, shell := range CompletionShells {
		s, _ := CompletionScript(shell, evil, "sshtrust")
		if strings.Contains(s, "it's `bad`") {
			t.Errorf("%s: description must be quoted", shell)
		}
	}
}

// The generated scripts must at least parse in the shells we have.
func TestCompletionScriptsParse(t *testing.T) {
	tree := testTree()
	for _, c := range []struct{ shell, bin string }{{"bash", "bash"}, {"zsh", "zsh"}} {
		bin, err := exec.LookPath(c.bin)
		if err != nil {
			t.Logf("%s not installed: syntax check skipped", c.bin)
			continue
		}
		s, _ := CompletionScript(c.shell, tree, "sshtrust")
		cmd := exec.Command(bin, "-n")
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s -n: %v\n%s", c.shell, err, out)
		}
	}
}
