# Using multiple CAs on one machine

Language: [Tiếng Việt](../../vi/user/multi-ca.md) · English

One machine can use multiple CAs at the same time (for example `https://trust-dev.wpublishing.io` and `https://trust.wpublishing.io`). Each CA is a **profile** with its own token, device key, certificate, cache and Host CA, located at `~/.sshtrust/profiles/<tên>/`; the list is at `~/.sshtrust/profiles.json`.

```sh
sshtrust ca add https://trust-dev.wpublishing.io            # default name: trust-dev (trust-dev-2 if taken)
sshtrust ca add https://trust.wpublishing.io --name prod
sshtrust ca list                                              # NAME, DEFAULT, DEVICE, CA
sshtrust ca default prod                                      # CA used when --ca is absent
sshtrust login --ca trust-dev                                 # each CA signs in and enrolls separately
sshtrust servers                                              # merges the servers of all CAs (CA column)
sshtrust ssh --ca prod sshd-1                                 # server with the same name in several CAs: choose the CA
sshtrust ca remove prod                                       # revokes the device at the CA, then deletes the profile (--local: only delete locally)
```

## How a CA is chosen

- Commands that work with a single CA (`login`, `enroll`, `cert`, `status`, `unenroll`, `logout`, `log`) choose the CA in this order: `--ca <name|url>`, the `SSHTRUST_CA` variable, the `SSHTRUST_CA_URL` variable (it only selects a profile with that address; it never creates a profile, and if the CA does not exist it reports an error along with `ca add`), the default CA. If there is exactly one CA, it is used; if there are several CAs and no default, it reports an error with a list.
- `servers`, `connect`, `ssh`, `status` (without `--ca`) and `sync-config` read all CAs (`--ca` or `SSHTRUST_CA` narrows it to one CA); a CA with a network error is reported and skipped, and the remaining CAs still run.
- `~/.sshtrust/ssh_config` has one `Host` group per CA with its own key and `known_hosts`. A server with the same name in two CAs gets no `Host` in ssh_config; use `sshtrust ssh --ca <CA> <server>`.
- Two CAs with overlapping `host_pattern` are rejected (no Host CA is written for the overlap, `ca add` does not add that CA, `sync-config` stops); the message names both CAs.

## Upgrading from the single-CA version

The state of the old single-CA version (files located directly in `~/.sshtrust`) is moved into `profiles/<tên>/` on the first run, without losing keys or tokens; run `sshtrust sync-config` again to update `ssh_config`. Exception: if the old `config.json` has no `ca_url` but `SSHTRUST_CA_URL` is set, that migration takes the address from the environment variable to create the profile; outside migration, the environment variable never creates a profile.

Design: [plans/multi-ca.md](../../vi/dev/plans/multi-ca.md) (Vietnamese).
