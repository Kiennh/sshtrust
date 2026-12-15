#!/usr/bin/env bash
# Verifies that the unit embedded in install-node.sh keeps the hardening/exec lines of the
# reference unit deploy/sshtrust-node.service (the two must not drift apart).
set -euo pipefail
cd "$(dirname "$0")"
rc=0
for line in \
  'ExecStartPre=+/usr/bin/install -d -m 0755 /etc/ssh/sshtrust' \
  'ExecStartPre=+/usr/bin/install -d -m 0755 /etc/sshtrust/exec.d' \
  'ExecStart=/usr/local/bin/sshtrust-node' \
  'Restart=always' \
  'RestartSec=5' \
  'ProtectSystem=strict' \
  'ReadWritePaths=/etc/ssh/sshtrust' \
  'ReadWritePaths=/etc/sshtrust/exec.d' \
  'NoNewPrivileges=true' \
  'PrivateTmp=true' \
  'ProtectHome=true' \
  'WantedBy=multi-user.target'; do
  for f in sshtrust-node.service install-node.sh; do
    if ! grep -qxF -- "$line" "$f"; then
      echo "check-install: thiếu dòng '$line' trong deploy/$f" >&2
      rc=1
    fi
  done
done
# The CA replaces these six declaration lines verbatim (internal/server): keep them exactly.
for line in \
  'CA_URL="${SSHTRUST_CA_URL:-@@CA_URL@@}"' \
  'TOKEN_URL="${SSHTRUST_TOKEN_URL:-@@TOKEN_URL@@}"' \
  'USER_CA_FP="${SSHTRUST_USER_CA_FINGERPRINT:-@@USER_CA_FP@@}"' \
  'CLIENT_ID_IN="${SSHTRUST_CLIENT_ID:-@@CLIENT_ID@@}"' \
  'SERVER_IN="${SSHTRUST_SERVER:-@@SERVER@@}"' \
  "SECRET_EMBED='@@CLIENT_SECRET@@'"; do
  if ! grep -qxF -- "$line" install-node.sh; then
    echo "check-install: dòng placeholder bị đổi: '$line'" >&2
    rc=1
  fi
done
# Each placeholder must appear on its declaration line only: the CA replaces EVERY occurrence, and
# a copy in a message or comment would be rewritten (the secret would end up in the wrong place).
for ph in '@@CA_URL@@' '@@TOKEN_URL@@' '@@USER_CA_FP@@' '@@CLIENT_ID@@' '@@SERVER@@' '@@CLIENT_SECRET@@'; do
  if [ "$(grep -cF -- "$ph" install-node.sh)" != 1 ]; then
    echo "check-install: placeholder $ph phải xuất hiện đúng 1 lần trong install-node.sh" >&2
    rc=1
  fi
done
# /dl/ is rate limited (429): the binary download must never retry quickly.
if grep -n -- '--retry' install-node.sh | grep -v 'CURL_OPTS=(-f' | grep -q .; then
  echo "check-install: install-node.sh dùng --retry ngoài CURL_OPTS (tải /dl/ không được retry dồn dập)" >&2
  rc=1
fi
# The node must be started and verified BEFORE sshd is told to trust the CA (a CA trusted with a
# KRL that is never refreshed is worse than not installing): keep that order in main().
order=$(grep -nE '^  (install_node_service|verify_node_service|configure_sshd|reload_sshd)( \|\| true)?$' install-node.sh | sed -E 's/^[0-9]+:  //; s/ \|\| true$//' | tr '\n' ' ')
if [ "$order" != "install_node_service verify_node_service configure_sshd reload_sshd " ]; then
  echo "check-install: sai thứ tự trong main(): '$order' (cần install_node_service, verify_node_service, configure_sshd, reload_sshd)" >&2
  rc=1
fi
exit $rc
