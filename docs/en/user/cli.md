# Everyday use of `sshtrust`

Language: [Tiếng Việt](../../vi/user/cli.md) · English

```bash
sshtrust servers                 # servers you can access (name, env, account, MFA required?)
sshtrust connect                 # pick a server/account with the picker: type to filter, ↑/↓, Enter
sshtrust ssh sshd-1              # or: sshtrust ssh ubuntu-dev@sshd-1 -- -L 8080:localhost:80
sshtrust cert -s sshd-1:ubuntu-dev   # only request a certificate, do not open ssh
sshtrust log                     # your own access history
```

`sshtrust ssh` automatically requests a certificate when one is missing or about to expire, then runs the real `ssh`.

## Autocomplete

Command names, flags, servers, accounts; it reads a local cache, so it is fast and makes no network calls.

```bash
source <(sshtrust completion bash)          # bash; add to ~/.bashrc
sshtrust completion zsh > "${fpath[1]}/_sshtrust"   # zsh
sshtrust completion fish > ~/.config/fish/completions/sshtrust.fish
sshtrust completion powershell | Out-String | Invoke-Expression   # PowerShell
```

## Use plain OpenSSH with `ssh <server-name>.sshtrust`

Includes shell autocomplete for `ssh`. The `.sshtrust` suffix ensures the alias never collides with a real host (for example `ssh sshd-1.sshtrust`).

```bash
sshtrust sync-config --install
```

The command asks for confirmation, backs up `~/.ssh/config`, and adds `Include ~/.sshtrust/ssh_config` at the top of the file; it refuses if an existing `Host` collides with an alias. Certificates are not renewed automatically this way; when one expires, run `sshtrust cert -s <server>`.

## Sign out and forget the device

- `sshtrust logout`: deletes the local token, revokes the refresh token, and opens the browser to end the Keycloak SSO session (the next `login` will ask for the password again). On a machine without a browser: `sshtrust logout --local`.
- `sshtrust unenroll`: revokes the device at the CA and then deletes the local key (`--yes` skips the prompt, `--local` only deletes locally). Enrolling again creates a new device that needs administrator approval again.

## Multiple CAs

One machine can use multiple CAs: see [multi-ca.md](multi-ca.md).
