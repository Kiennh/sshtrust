package agent

import (
	"fmt"
	"strings"

	"github.com/evgcorp/sshtrust/internal/i18n"
)

// CompletionShells lists the shells CompletionScript supports.
var CompletionShells = []string{"bash", "zsh", "fish", "powershell"}

// CompletionInstallHelp explains how to install the script of each shell.
const CompletionInstallHelp = `Cài đặt (chạy một lần, rồi mở lại terminal):
  bash        echo 'source <(sshtrust completion bash)' >> ~/.bashrc
  zsh         echo 'source <(sshtrust completion zsh)' >> ~/.zshrc      # sau dòng compinit
              hoặc: sshtrust completion zsh > "${fpath[1]}/_sshtrust"
  fish        sshtrust completion fish > ~/.config/fish/completions/sshtrust.fish
  powershell  sshtrust completion powershell | Out-String | Invoke-Expression
              (thêm dòng trên vào $PROFILE để dùng thường xuyên)
Gợi ý tên server/account đọc từ cache ~/.sshtrust/servers.json (không gọi mạng).`

// CompletionScript returns the completion script of shell. Top-level command
// names are embedded (instant, no process); everything deeper is answered by
// the hidden `<prog> __complete` command, which reads the local cache.
func CompletionScript(shell string, root *CmdSpec, prog string) (string, error) {
	var cmds []CmdSpec
	for _, c := range root.Subs {
		if !c.Hidden {
			cmds = append(cmds, c)
		}
	}
	switch shell {
	case "bash":
		return bashScript(prog, cmds), nil
	case "zsh":
		return zshScript(prog, cmds), nil
	case "fish":
		return fishScript(prog, cmds), nil
	case "powershell", "pwsh":
		return powershellScript(prog, cmds), nil
	}
	return "", fmt.Errorf("%s", fmt.Sprintf(i18n.T("completion.unsupported_shell"), shell, strings.Join(CompletionShells, ", ")))
}

// posixQuote single-quotes s for POSIX shells and fish.
func posixQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// fishQuote single-quotes s for fish (backslash and quote are escaped).
func fishQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func bashScript(prog string, cmds []CmdSpec) string {
	names := make([]string, len(cmds))
	for i, c := range cmds {
		names[i] = c.Name
	}
	return strings.NewReplacer("@PROG@", prog, "@CMDS@", strings.Join(names, " ")).Replace(`# bash completion cho @PROG@ — cài đặt: source <(@PROG@ completion bash)
_@PROG@_complete() {
  local line="${COMP_LINE:0:COMP_POINT}" cur out l i prefix=""
  local -a words
  read -ra words <<<"$line"
  [[ "$line" =~ [[:space:]]$ ]] && words+=("")
  cur="${words[${#words[@]}-1]}"
  COMPREPLY=()
  if (( ${#words[@]} == 2 )); then
    out=$(compgen -W "@CMDS@" -- "$cur")
  else
    out=$("${words[0]}" __complete "${words[@]:1}" 2>/dev/null | cut -f1)
  fi
  # COMP_WORDBREAKS contains ':' (and maybe '@'): readline only replaces the
  # text after the last break character, so trim the same prefix off the replies.
  for (( i=${#cur}-1; i>=0; i-- )); do
    if [[ "$COMP_WORDBREAKS" == *"${cur:i:1}"* ]]; then prefix="${cur:0:i+1}"; break; fi
  done
  while IFS= read -r l; do
    [[ -n "$l" ]] && COMPREPLY+=("${l#"$prefix"}")
  done <<<"$out"
}
complete -F _@PROG@_complete @PROG@
`)
}

func zshScript(prog string, cmds []CmdSpec) string {
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString("    " + posixQuote(strings.ReplaceAll(c.Name, ":", `\:`)+":"+c.Desc) + "\n")
	}
	return strings.NewReplacer("@PROG@", prog, "@CMDS@", strings.TrimRight(b.String(), "\n")).Replace(`#compdef @PROG@
# zsh completion cho @PROG@ — cài đặt: source <(@PROG@ completion zsh)  (sau compinit)
compdef _@PROG@ @PROG@
_@PROG@() {
  local -a items cmds
  local line v d
  if (( CURRENT == 2 )); then
    cmds=(
@CMDS@
    )
    _describe -t commands 'lệnh' cmds
    return
  fi
  for line in "${(@f)$(${words[1]} __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}"; do
    [[ -z $line ]] && continue
    v=${line%%$'\t'*}
    d=""
    [[ $line == *$'\t'* ]] && d=${line#*$'\t'}
    items+=("${v//:/\\:}:${d}")
  done
  (( ${#items} )) && _describe -t values 'gợi ý' items
}
# don't run the completion function when being sourced
if [ "$funcstack[1]" = "_@PROG@" ]; then _@PROG@ "$@"; fi
`)
}

func fishScript(prog string, cmds []CmdSpec) string {
	var b strings.Builder
	for _, c := range cmds {
		fmt.Fprintf(&b, "complete -c %s -n '__fish_use_subcommand' -a %s -d %s\n", prog, fishQuote(c.Name), fishQuote(c.Desc))
	}
	return strings.NewReplacer("@PROG@", prog, "@CMDS@", strings.TrimRight(b.String(), "\n")).Replace(`# fish completion cho @PROG@ — cài đặt: @PROG@ completion fish > ~/.config/fish/completions/@PROG@.fish
function __@PROG@_complete
    set -l toks (commandline -opc)
    set -l cur (commandline -ct)
    $toks[1] __complete $toks[2..-1] "$cur" 2>/dev/null
end
complete -c @PROG@ -f
@CMDS@
complete -c @PROG@ -n 'not __fish_use_subcommand' -a '(__@PROG@_complete)'
`)
}

func powershellScript(prog string, cmds []CmdSpec) string {
	var b strings.Builder
	for _, c := range cmds {
		fmt.Fprintf(&b, "        @(%s, %s)\n", psQuote(c.Name), psQuote(c.Desc))
	}
	return strings.NewReplacer("@PROG@", prog, "@CMDS@", strings.TrimRight(b.String(), "\n")).Replace(`# PowerShell completion cho @PROG@ — cài đặt: @PROG@ completion powershell | Out-String | Invoke-Expression
Register-ArgumentCompleter -Native -CommandName @PROG@ -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $words = @($commandAst.CommandElements | Where-Object { $_.Extent.EndOffset -le $cursorPosition } | ForEach-Object { $_.ToString() })
    $typing = ($wordToComplete -ne '')
    $before = $words.Count - 1 - $(if ($typing) { 1 } else { 0 })   # words between the program and the current one
    $results = @()
    if ($before -le 0) {
        $commands = @(
@CMDS@
        )
        foreach ($c in $commands) {
            if ($c[0].StartsWith($wordToComplete)) {
                $results += [System.Management.Automation.CompletionResult]::new($c[0], $c[0], 'ParameterValue', $c[1])
            }
        }
        return $results
    }
    $rest = @($words | Select-Object -Skip 1)
    if (-not $typing) { $rest = @('--next') + $rest }   # PowerShell drops empty native arguments
    $prev = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        & $words[0] __complete @rest 2>$null | ForEach-Object {
            $p = "$_" -split "` + "`t" + `", 2
            $tip = if ($p.Count -gt 1 -and $p[1]) { $p[1] } else { $p[0] }
            $results += [System.Management.Automation.CompletionResult]::new($p[0], $p[0], 'ParameterValue', $tip)
        }
    } finally { [Console]::OutputEncoding = $prev }
    return $results
}
`)
}
