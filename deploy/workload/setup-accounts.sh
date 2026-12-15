#!/bin/sh
# Creates the accounts that workload certificates log in as on a server: deploy and ops (root only).
# Usage: sudo sh deploy/workload/setup-accounts.sh [deploy] [ops]   (default: both)
#
# Idempotent: an existing account keeps its uid, home and groups. The shell is set to /bin/sh, not to nologin:
# sshd runs a forced command (sshtrust-node exec ...) through the login shell, so nologin would refuse it. The
# password field becomes "*" (no password login, never a valid hash). It is NOT locked with usermod -L / passwd -l: OpenSSH
# refuses every login to a locked account, certificates included ("account is locked"). There is no authorized_keys (the
# sshtrust sshd drop-in sets AuthorizedKeysFile none) and no sudo rule here: grant the minimum in
# /etc/sudoers.d/sshtrust-<name> (see deploy/workload/sudoers/, check with visudo -c). Refuses to run if an account is in
# sudo/wheel/admin.
set -eu

die() { echo "setup-accounts: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
command -v useradd >/dev/null 2>&1 || die "useradd not found (Debian/Ubuntu/RHEL family expected)"

[ "$#" -gt 0 ] || set -- deploy ops
for name in "$@"; do
  case "$name" in
    deploy|ops) ;;
    *) die "unknown account '$name' (only deploy and ops)" ;;
  esac
done

for name in "$@"; do
  if ! id "$name" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/sh --comment "sshtrust workload account (no interactive login)" "$name"
    echo "created $name"
  fi
  # Refuse an account that already has administrative rights: the workload would inherit them.
  for g in sudo wheel admin; do
    if getent group "$g" >/dev/null 2>&1 && id -nG "$name" | tr ' ' '\n' | grep -qx "$g"; then
      die "$name is in group $g: remove it first (a workload account must not be an administrator)"
    fi
  done
  current=$(getent passwd "$name" | cut -d: -f7)
  if [ "$current" != /bin/sh ]; then
    usermod --shell /bin/sh "$name"
    echo "$name: shell set to /bin/sh (was $current)"
  fi
  if [ "$(getent shadow "$name" | cut -d: -f2)" != '*' ]; then
    usermod -p '*' "$name"
    echo "$name: password field set to * (no password login; not locked, certificates still work)"
  fi
done

# Any sudo rule written for these accounts must pass the sudo parser before sudo reads it.
if [ -d /etc/sudoers.d ]; then
  for f in /etc/sudoers.d/sshtrust-*; do
    [ -e "$f" ] || continue
    visudo -cf "$f" >/dev/null || die "$f does not pass visudo -c"
  done
fi
echo "setup-accounts: done ($*)"
