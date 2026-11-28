#!/bin/bash
# Runs INSIDE the test container (see run.sh): one scenario per invocation, in a fresh container.
# Fake systemctl/systemd-run/journalctl from /opt/stubs; real sshd for 'sshd -t/-T'.
set -u
export PATH=/opt/stubs:$PATH
INST=/t/install-node.sh
FAILS=0
ARGS=""
ok() { printf '  ok   %s\n' "$*"; }
bad() { printf '  FAIL %s\n' "$*"; FAILS=$((FAILS + 1)); }
expect() { # expect <description> <command...>
  local d=$1; shift
  if "$@"; then ok "$d"; else bad "$d"; fi
}
has() { grep -qF -- "$2" "$1"; }          # has <file> <text>
hasnt() { ! grep -qF -- "$2" "$1" 2>/dev/null; }

setup() {
  mkdir -p /srv /dist /run/sshd /run/systemd/system
  cp /d/sshtrust-node-linux-* /d/SHA256SUMS /dist/
  : >/var/log/fake-systemctl.log
  for n in ca1 ca2 ca3 host_ca; do ssh-keygen -q -t ecdsa -b 256 -N '' -C "$n" -f /srv/$n; done
  HFP=$(ssh-keygen -l -E sha256 -f /srv/host_ca.pub | awk '{print $2}')
  cp /srv/ca1.pub /srv/user.pub
  FP1=$(ssh-keygen -l -E sha256 -f /srv/ca1.pub | awk '{print $2}')
  FP2=$(ssh-keygen -l -E sha256 -f /srv/ca2.pub | awk '{print $2}')
  : >/srv/empty.spec
  ssh-keygen -q -k -f /srv/krl -s /srv/ca1.pub /srv/empty.spec 2>/dev/null || ssh-keygen -k -f /srv/krl /srv/empty.spec
  python3 -I /opt/fake_ca.py &
  sleep 1
  printf 'topsecret' >/root/secret && chmod 600 /root/secret
  cp /etc/ssh/sshd_config /srv/sshd_config.pristine
}
install_env() { # common env for the installer; extra VAR=val args are appended
  env SSHTRUST_CA_URL=http://127.0.0.1:8080 SSHTRUST_TOKEN_URL=http://127.0.0.1:8080/token \
    SSHTRUST_INSECURE_DEV=1 SSHTRUST_CLIENT_ID=sshtrust-node-db1 SSHTRUST_SERVER=db1 SSHTRUST_VERBOSE="${VERBOSE-1}" \
    SSHTRUST_USER_CA_FINGERPRINT="${PIN:-$FP1}" SSHTRUST_CLIENT_SECRET_FILE="${SECRET_FILE-/root/secret}" "$@" bash $INST $ARGS
}
untouched() { # nothing was installed or changed
  expect "no binary"            test ! -e /usr/local/bin/sshtrust-node
  expect "no /etc/ssh/sshtrust" test ! -e /etc/ssh/sshtrust
  expect "no sshd drop-in"      test ! -e /etc/ssh/sshd_config.d/00-sshtrust.conf
  expect "no /etc/sshtrust"     test ! -e /etc/sshtrust
  expect "no unit"              test ! -e /etc/systemd/system/sshtrust-node.service
  expect "sshd_config unchanged" cmp -s /etc/ssh/sshd_config /srv/sshd_config.cur
}

s_baseline() {
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "success banner" has /tmp/out "✔ CÀI XONG: db1 (sshtrust-node-db1)"
  expect "secret in /etc/sshtrust 0600 root" test "$(stat -c '%a %u' /etc/sshtrust/node-client-secret)" = "600 0"
  expect "dir 0700" test "$(stat -c %a /etc/sshtrust)" = 700
  expect "unit points at default secret" has /etc/systemd/system/sshtrust-node.service.d/10-config.conf 'SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret'
  expect "secret value not in unit/drop-in" hasnt /etc/systemd/system/sshtrust-node.service.d/10-config.conf topsecret
  expect "user_ca.pub has pinned key" has /etc/ssh/sshtrust/user_ca.pub "$(awk '{print $2}' /srv/ca1.pub)"
  expect "binary 0755 root" test "$(stat -c '%a %u' /usr/local/bin/sshtrust-node)" = "755 0"
  expect "no temp binary left" test -z "$(ls -A /usr/local/bin | grep '^\.sshtrust-node')"
  expect "sshd reloaded once" test "$(grep -c 'systemctl reload ssh' /var/log/fake-systemctl.log)" = 1
  expect "trial ran in systemd-run sandbox" has /var/log/fake-systemd-run.log 'ProtectSystem=strict'
  expect "sandbox has PrivateTmp+ProtectHome+ReadWritePaths" grep -q 'PrivateTmp=yes.*ProtectHome=yes.*ReadWritePaths=/etc/ssh/sshtrust' /var/log/fake-systemd-run.log
  expect "trial has RuntimeMaxSec=120 (kills the unit, not just the client)" has /var/log/fake-systemd-run.log 'RuntimeMaxSec=120'
  # M-a: the node is started (and verified) BEFORE sshd is told to trust the CA
  local rs rl
  rs=$(grep -n 'restart sshtrust-node' /var/log/fake-systemctl.log | head -1 | cut -d: -f1)
  rl=$(grep -n 'reload ssh' /var/log/fake-systemctl.log | head -1 | cut -d: -f1)
  expect "node restarted before sshd reload ($rs < $rl)" test -n "$rs" -a -n "$rl" -a "$rs" -lt "$rl"
  # L5: checksums were computed inside the 0700 work dir, never under /usr/local/bin
  expect "checksum only on work-dir files" hasnt /var/log/sha256sum.log /usr/local/bin/sshtrust-node
  expect "checksum of work-dir download logged" grep -q '/tmp/tmp\..*/sshtrust-node' /var/log/sha256sum.log
}
s_dryrun() {
  ARGS=--dry-run install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  untouched
}
# ---- M1
s_m1_conflict() {
  ssh-keygen -q -k -f /etc/ssh/revoked_keys -s /srv/ca1.pub /srv/empty.spec 2>/dev/null
  echo 'RevokedKeys /etc/ssh/revoked_keys' >>/etc/ssh/sshd_config
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "names the existing value" has /tmp/out '/etc/ssh/revoked_keys'
  expect "mentions SSHTRUST_FORCE" has /tmp/out 'SSHTRUST_FORCE=1'
  untouched
}
s_m1_force() {
  ssh-keygen -q -k -f /etc/ssh/revoked_keys -s /srv/ca1.pub /srv/empty.spec 2>/dev/null
  # RevokedKeys placed AFTER the Include: the 00- drop-in wins (FORCE accepts that), with a warning
  echo 'RevokedKeys /etc/ssh/revoked_keys' >>/etc/ssh/sshd_config
  SSHTRUST_FORCE=1 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0 with FORCE" test $rc = 0
  expect "big warning" has /tmp/out 'SSHTRUST_FORCE=1: tiếp tục'
  expect "effective revokedkeys is sshtrust's" sh -c "sshd -T | grep -qix 'revokedkeys /etc/ssh/sshtrust/revoked.krl'"
}
s_m1_postcheck_rollback() {
  # No Include in sshd_config + a stale drop-in that sorts before ours: invisible to the pre-check,
  # but it wins once the installer inserts the Include -> post-check must roll everything back.
  grep -v '^Include' /srv/sshd_config.pristine >/etc/ssh/sshd_config
  ssh-keygen -q -k -f /etc/ssh/revoked_keys -s /srv/ca1.pub /srv/empty.spec 2>/dev/null
  mkdir -p /etc/ssh/sshd_config.d
  echo 'RevokedKeys /etc/ssh/revoked_keys' >/etc/ssh/sshd_config.d/00-a.conf
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  SSHTRUST_FORCE=1 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero (FORCE does not excuse a wrong global revokedkeys)" test $rc != 0
  expect "says rolled back" has /tmp/out 'Đã khôi phục cấu hình sshd như cũ'
  expect "sshd_config restored byte for byte" cmp -s /etc/ssh/sshd_config /srv/sshd_config.cur
  expect "drop-in removed" test ! -e /etc/ssh/sshd_config.d/00-sshtrust.conf
  expect "sshd not reloaded" hasnt /var/log/fake-systemctl.log 'reload ssh'
  expect "no success banner" hasnt /tmp/out '✔ CÀI XONG'
}
# ---- M2 / L1 / L2
s_m2_tmp_secret() {
  printf 'tmpsecret' >/tmp/secret && chmod 600 /tmp/secret
  SECRET_FILE=/tmp/secret install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "copied to /etc/sshtrust" test "$(cat /etc/sshtrust/node-client-secret)" = tmpsecret
  expect "unit does not point at /tmp" hasnt /etc/systemd/system/sshtrust-node.service.d/10-config.conf '/tmp/secret'
  expect "unit points at default" has /etc/systemd/system/sshtrust-node.service.d/10-config.conf 'SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret'
  expect "trial used the copy" has /tmp/out 'Sao chép secret từ /tmp/secret'
}
s_m2_dotdot_symlink() {
  printf 'linksecret' >/tmp/real && chmod 600 /tmp/real && ln -s /tmp/real /var/tmp/link
  SECRET_FILE=/var/tmp/../tmp/link install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "content copied through symlink+.." test "$(cat /etc/sshtrust/node-client-secret)" = linksecret
  expect "unit points at default" has /etc/systemd/system/sshtrust-node.service.d/10-config.conf 'SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret'
}
s_m2_rerun_default() {
  install_env >/tmp/out1 2>&1
  local before; before=$(stat -c %i /etc/sshtrust/node-client-secret)
  SECRET_FILE=/etc/sshtrust/node-client-secret install_env >/tmp/out 2>&1; local rc=$?
  expect "rerun exit 0" test $rc = 0
  expect "kept as is" has /tmp/out 'Dùng lại file secret mặc định'
  expect "same inode (not rewritten)" test "$(stat -c %i /etc/sshtrust/node-client-secret)" = "$before"
  expect "still 0600 root" test "$(stat -c '%a %u' /etc/sshtrust/node-client-secret)" = "600 0"
}
s_m2_service_fails() {
  # service "active" but its log shows the secret problem -> installer must fail, not claim success
  echo '{"level":"ERROR","msg":"principals sync failed","err":"reading client secret file: open /x: permission denied"}' >/srv/journal.txt
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "no success banner" hasnt /tmp/out '✔ CÀI XONG'
  expect "explains" has /tmp/out 'reading client secret file'
  expect "M-a: sshd NOT configured when the node is unhealthy" test ! -e /etc/ssh/sshd_config.d/00-sshtrust.conf
  expect "M-a: sshd NOT reloaded" hasnt /var/log/fake-systemctl.log 'reload ssh'
  expect "says sshd untouched" has /tmp/out 'Cấu hình sshd CHƯA bị đổi'
  : >/srv/journal.txt; touch /srv/inactive
  install_env >/tmp/out 2>&1; rc=$?
  expect "inactive unit: exit non-zero" test $rc != 0
  expect "inactive unit: no success banner" hasnt /tmp/out '✔ CÀI XONG'
}
s_l2_owner_mode() {
  printf 's' >/root/other && chmod 600 /root/other && chown 1234:1234 /root/other
  SECRET_FILE=/root/other install_env >/tmp/out 2>&1; local rc=$?
  expect "non-root owner refused" test $rc != 0
  expect "says uid" has /tmp/out 'thuộc uid 1234'
  expect "nothing copied" test ! -e /etc/sshtrust
  printf 's' >/root/open && chmod 644 /root/open
  SECRET_FILE=/root/open install_env >/tmp/out 2>&1; rc=$?
  expect "mode 0644 -> warning, still copied" test $rc = 0
  expect "warns about mode" has /tmp/out 'cho group/others truy cập (mode 644)'
  expect "copy is 0600" test "$(stat -c %a /etc/sshtrust/node-client-secret)" = 600
  rm -rf /etc/sshtrust
  printf 's' >/root/g && chmod 604 /root/g
  SECRET_FILE=/root/g install_env >/tmp/out 2>&1
  expect "mode 0604 (others-read only; old check missed it) warns" has /tmp/out '(mode 604)'
}
s_l1_env_secret() {
  SECRET_FILE= SSHTRUST_CLIENT_SECRET=envsecret install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "warns about ps/sudo log" has /tmp/out 'dòng lệnh của sudo/env'
  expect "secret stored in file" test "$(cat /etc/sshtrust/node-client-secret)" = envsecret
  expect "secret not echoed" hasnt /tmp/out envsecret
}
# ---- M3
s_m3_foreign_appended() {
  cat /srv/ca1.pub /srv/ca3.pub >/srv/user.pub
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "reports unpinned key" has /tmp/out 'KHÔNG nằm trong vân tay đã ghim'
  untouched
}
s_m3_two_pins() {
  # rotation: pin old+new; CA serves old + new, comments and blank lines allowed
  { echo '# rotation'; cat /srv/ca1.pub; echo; echo '   # new'; cat /srv/ca2.pub; } >/srv/user.pub
  PIN="$FP1,$FP2" install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "two keys installed" test "$(grep -c . /etc/ssh/sshtrust/user_ca.pub)" = 2
  expect "no comments in installed file" hasnt /etc/ssh/sshtrust/user_ca.pub '#'
  expect "unit env carries both pins" has /etc/systemd/system/sshtrust-node.service.d/10-config.conf "SSHTRUST_USER_CA_FINGERPRINT=$FP1,$FP2"
  rm -rf /etc/ssh/sshtrust /usr/local/bin/sshtrust-node /etc/ssh/sshd_config.d/00-sshtrust.conf
  PIN="$FP1 $FP2" install_env >/tmp/out 2>&1; rc=$?
  expect "space-separated pins work" test $rc = 0
}
s_m3_bad_pin() {
  PIN="SHA256:short" install_env >/tmp/out 2>&1; local rc=$?
  expect "malformed pin refused" test $rc != 0
  PIN="$FP1,MD5:aa:bb" install_env >/tmp/out 2>&1; rc=$?
  expect "malformed pin in list refused" test $rc != 0
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  untouched
}
s_m3_garbage() {
  { cat /srv/ca1.pub; echo 'command="x" ssh-rsa AAAA'; } >/srv/user.pub
  install_env >/tmp/out 2>&1; local rc=$?
  expect "option line refused" test $rc != 0
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  untouched
}
s_ld_env_and_file() {
  SSHTRUST_CLIENT_SECRET=envsecret install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0 (file wins)" test $rc = 0
  expect "warns although the file is used" has /tmp/out 'bị bỏ qua vì có SSHTRUST_CLIENT_SECRET_FILE'
  expect "file content used, not env" test "$(cat /etc/sshtrust/node-client-secret)" = topsecret
}
s_m3_dup_and_cap() {
  cat /srv/ca1.pub /srv/ca1.pub >/srv/user.pub
  install_env >/tmp/out 2>&1; local rc=$?
  expect "duplicate key accepted" test $rc = 0
  expect "written once" test "$(grep -c . /etc/ssh/sshtrust/user_ca.pub)" = 1
  rm -rf /etc/ssh/sshtrust /usr/local/bin/sshtrust-node /etc/ssh/sshd_config.d/00-sshtrust.conf /etc/sshtrust
  for _ in $(seq 21); do cat /srv/ca1.pub; done >/srv/user.pub
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; rc=$?
  expect "21 key lines refused" test $rc != 0
  expect "says too many" has /tmp/out 'quá nhiều khóa'
  { echo 'not a key at all'; cat /srv/ca1.pub; } >/srv/user.pub
  install_env >/tmp/out 2>&1; rc=$?
  expect "garbage line mixed with the pinned key refused (same as the node)" test $rc != 0
}
# ---- M1 (H1): Match blocks
add_match() { # add_match <file> <text>
  printf '%s\n' "$2" >>"$1"
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
}
s_h1_match_none() {
  add_match /etc/ssh/sshd_config 'Match Address 10.0.0.0/8
    RevokedKeys none'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "prints file:line of the directive" grep -q 'sshd_config:[0-9]*: RevokedKeys none' /tmp/out
  expect "mentions SSHTRUST_FORCE" has /tmp/out 'SSHTRUST_FORCE=1'
  untouched
}
s_h1_match_force() {
  add_match /etc/ssh/sshd_config 'Match Address 10.0.0.0/8
    RevokedKeys none'
  SSHTRUST_FORCE=1 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0 with FORCE" test $rc = 0
  expect "big warning names the Match override" grep -q 'khối Match GHI ĐÈ drop-in sshtrust.*revokedkeys' /tmp/out
  expect "global view still sshtrust's" sh -c "sshd -T | grep -qix 'revokedkeys /etc/ssh/sshtrust/revoked.krl'"
  expect "10.x connection really has no KRL (what the warning is about)" sh -c "sshd -T -C user=bob,host=x,addr=10.0.0.5 | grep -qix 'revokedkeys none'"
}
s_h1_match_in_include() {
  printf 'Match User bob\n  AuthorizedPrincipalsFile none\n' >/etc/ssh/sshd_config.d/50-legacy.conf
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "names the included file and line" grep -q '50-legacy.conf:2:' /tmp/out
  untouched
}
s_h1_match_case_equals() {
  add_match /etc/ssh/sshd_config 'mAtCh user bob
  revokedKEYS=none'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "mixed case + Directive=value still caught" test $rc != 0
  expect "reports the line" grep -q 'revokedKEYS=none' /tmp/out
  untouched
}
s_h1_match_include_inside_match() {
  # a Match in the main file, then Include of a file that sets a directive: that file is in scope too
  mkdir -p /etc/ssh/extra && printf 'TrustedUserCAKeys /etc/ssh/other_ca.pub\n' >/etc/ssh/extra/ca.conf
  add_match /etc/ssh/sshd_config 'Match User bob
  Include /etc/ssh/extra/*.conf'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "directive reached through Include under Match caught" test $rc != 0
  expect "names the extra file" grep -q 'extra/ca.conf:1:' /tmp/out
  untouched
}
s_h1_match_other_directives() {
  add_match /etc/ssh/sshd_config 'Match User bob
    PermitRootLogin no
    X11Forwarding no
Match Address 10.0.0.0/8
    PasswordAuthentication no'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "Match with other directives does NOT block" test $rc = 0
  expect "no conflict reported" has /tmp/out 'Không có thiết lập xung đột'
  expect "post-check evaluated Match contexts without complaint" hasnt /tmp/out 'CHƯA kiểm hết'
  expect "drop-in installed" test -e /etc/ssh/sshd_config.d/00-sshtrust.conf
}
s_h1_match_group_partial() {
  # criteria that cannot be reproduced for 'sshd -T -C' must be reported as not fully checked
  add_match /etc/ssh/sshd_config 'Match Group wheel
    PermitRootLogin no'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "warns the Match was not fully checked" has /tmp/out 'CHƯA kiểm hết khối Match'
}
# ---- M-1 (round 3): double quotes in keywords/values, Include depth, Include with spaces
s_m1q_quoted_match() {
  add_match /etc/ssh/sshd_config '"Match" User deploy
    RevokedKeys none'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "quoted Match keyword caught" test $rc != 0
  expect "reports the directive line" grep -q 'RevokedKeys none' /tmp/out
  untouched
}
s_m1q_quoted_value_and_key() {
  add_match /etc/ssh/sshd_config 'Match User "deploy"
    "RevokedKeys" none'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "quoted value + quoted directive caught" test $rc != 0
  expect "reports the line" grep -q '"RevokedKeys" none' /tmp/out
  untouched
  # With FORCE the post-check must still evaluate the Match context (quotes stripped from user=)
  SSHTRUST_FORCE=1 install_env >/tmp/out 2>&1; rc=$?
  expect "FORCE: exit 0" test $rc = 0
  expect "FORCE: warning names revokedkeys" grep -q 'khối Match GHI ĐÈ drop-in sshtrust.*revokedkeys' /tmp/out
}
s_m1q_quote_inside_keyword() {
  add_match /etc/ssh/sshd_config 'Match User bob
    Revoked"Keys" none'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "Revoked\"Keys\" caught" test $rc != 0
  untouched
}
s_m1q_include_depth() {
  # 10 levels of Include, the Match + directive at the bottom: must still be found
  mkdir -p /etc/ssh/chain
  for i in $(seq 1 9); do echo "Include /etc/ssh/chain/c$((i + 1)).conf" >/etc/ssh/chain/c$i.conf; done
  printf 'Match User bob\n  RevokedKeys none\n' >/etc/ssh/chain/c10.conf
  add_match /etc/ssh/sshd_config 'Include /etc/ssh/chain/c1.conf'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "10-level chain scanned to the bottom" test $rc != 0
  expect "names the deepest file" grep -q 'chain/c10.conf:2:' /tmp/out
  untouched
  # 18 levels: deeper than sshd's 16 -> cannot prove anything: blocked, not silently ignored
  rm -rf /etc/ssh/chain; mkdir -p /etc/ssh/chain
  for i in $(seq 1 17); do echo "Include /etc/ssh/chain/c$((i + 1)).conf" >/etc/ssh/chain/c$i.conf; done
  echo '# end' >/etc/ssh/chain/c18.conf
  cp /srv/sshd_config.pristine /etc/ssh/sshd_config
  add_match /etc/ssh/sshd_config 'Include /etc/ssh/chain/c1.conf'
  install_env >/tmp/out 2>&1; rc=$?
  expect "too deep: blocked" test $rc != 0
  expect "says the scan is incomplete" has /tmp/out 'Không quét hết được cấu hình sshd'
  untouched
}
s_m1q_include_with_spaces() {
  mkdir -p "/etc/ssh/my conf"
  printf 'Match User bob\n  RevokedKeys none\n' >"/etc/ssh/my conf/x.conf"
  add_match /etc/ssh/sshd_config 'Include "/etc/ssh/my conf/x.conf"'
  install_env >/tmp/out 2>&1; local rc=$?
  expect "Include with a quoted path containing a space is followed" test $rc != 0
  expect "names the file" grep -q 'my conf/x.conf:2:' /tmp/out
  untouched
  # unbalanced quote in Include: cannot be followed -> blocked
  cp /srv/sshd_config.pristine /etc/ssh/sshd_config
  add_match /etc/ssh/sshd_config 'Include "/etc/ssh/my conf/x.conf'
  install_env >/tmp/out 2>&1; rc=$?
  expect "unbalanced quote: blocked as incomplete" test $rc != 0
  expect "says why" has /tmp/out 'dấu nháy không cân'
}
# ---- L-3: -o/-f from the unit's start command or EnvironmentFile
unit_show() { # unit_show <argv> [environment-file]
  {
    printf 'ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd %s ; ignore_errors=no ; start_time=[n/a] }\n' "$1"
    [ -z "${2:-}" ] || printf 'EnvironmentFiles=%s (ignore_errors=yes)\n' "$2"
  } >/srv/unit_show
}
s_l3_env_o_blocks() {
  printf '# options\nSSHD_OPTS="-o RevokedKeys=none"\n' >/etc/default/ssh
  unit_show '-D $SSHD_OPTS' /etc/default/ssh
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "-o RevokedKeys from an EnvironmentFile blocks" test $rc != 0
  expect "explains command-line -o beats config" has /tmp/out 'Tùy chọn dòng lệnh THẮNG'
  untouched
  SSHTRUST_FORCE=1 install_env >/tmp/out 2>&1; rc=$?
  expect "FORCE proceeds" test $rc = 0
}
s_l3_exec_o_blocks() {
  unit_show '-D -oTrustedUserCAKeys=/etc/ssh/other.pub'
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "-oTrustedUserCAKeys in ExecStart blocks" test $rc != 0
  untouched
}
s_l3_exec_f_blocks() {
  unit_show '-D -f /etc/ssh/other_sshd_config'
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "-f another config blocks" test $rc != 0
  expect "names the file" has /tmp/out '/etc/ssh/other_sshd_config'
  untouched
  unit_show '-D -f /etc/ssh/sshd_config'
  install_env >/tmp/out 2>&1; rc=$?
  expect "-f pointing at the normal config is fine" test $rc = 0
}
s_l3_env_harmless_o_warns() {
  printf 'OPTIONS="-o LogLevel=DEBUG"\n' >/etc/sysconfig-sshd
  unit_show '-D $OPTIONS' /etc/sysconfig-sshd
  install_env >/tmp/out 2>&1; local rc=$?
  expect "harmless -o does not block" test $rc = 0
  expect "but warns that sshd -T cannot see it" has /tmp/out "'sshd -T' không thấy"
}
# ---- M-b: stale drop-ins would start to apply once the Include is inserted
s_mb_stale_dropin() {
  grep -v '^Include' /srv/sshd_config.pristine >/etc/ssh/sshd_config
  printf 'PasswordAuthentication yes\n' >/etc/ssh/sshd_config.d/10-stale.conf
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "names the stale file" has /tmp/out '10-stale.conf'
  expect "no Include was inserted" test ! -e /etc/ssh/sshd_config.sshtrust-bak
  untouched
}
s_mb_no_stale_ok() {
  # no Include and an EMPTY sshd_config.d: the Include is inserted as before
  grep -v '^Include' /srv/sshd_config.pristine >/etc/ssh/sshd_config
  rm -f /etc/ssh/sshd_config.d/*.conf
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "Include inserted at the top" has /etc/ssh/sshd_config 'Include /etc/ssh/sshd_config.d/*.conf'
}
# ---- binary restored when the trial fails (info item)
s_binary_restore() {
  install_env >/tmp/out 2>&1
  local before; before=$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}')
  for a in amd64 arm64; do echo junk >>/dist/sshtrust-node-linux-$a; done
  (cd /dist && sha256sum sshtrust-node-linux-amd64 sshtrust-node-linux-arm64 >SHA256SUMS)
  install_env SSHTRUST_SERVER=wrong-name >/tmp/out 2>&1; local rc=$?
  expect "trial fails" test $rc != 0
  expect "says binary restored" has /tmp/out 'binary, secret và user_ca.pub được trả về như cũ'
  expect "old binary back in place" test "$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}')" = "$before"
  expect "no .prev left" test ! -e /usr/local/bin/sshtrust-node.prev
  # a fresh install whose trial fails leaves no binary at all
  rm -rf /usr/local/bin/sshtrust-node /etc/ssh/sshtrust /etc/sshtrust /etc/systemd/system/sshtrust-node.service*  /etc/ssh/sshd_config.d/00-sshtrust.conf
  install_env SSHTRUST_SERVER=wrong-name >/tmp/out 2>&1; rc=$?
  expect "fresh install, trial fails" test $rc != 0
  expect "no binary left behind" test ! -e /usr/local/bin/sshtrust-node
  expect "no .prev left (fresh)" test ! -e /usr/local/bin/sshtrust-node.prev
}
# ---- L-4: a failing trial must not leave the new secret / user_ca.pub behind
s_l4_trial_rollback() {
  install_env >/tmp/out 2>&1
  printf 'newsecret' >/root/new && chmod 600 /root/new
  cp /etc/ssh/sshtrust/user_ca.pub /srv/uca.before
  local before_secret; before_secret=$(cat /etc/sshtrust/node-client-secret)
  # new CA key served under a two-pin list so user_ca.pub would change; wrong server name fails the trial
  cp /srv/ca2.pub /srv/user.pub
  PIN="$FP1,$FP2" SECRET_FILE=/root/new install_env SSHTRUST_SERVER=wrong-name >/tmp/out 2>&1; local rc=$?
  expect "trial fails" test $rc != 0
  expect "old secret untouched" test "$(cat /etc/sshtrust/node-client-secret)" = "$before_secret"
  expect "no staged secret left" test "$(ls /etc/sshtrust | wc -l)" = 1
  expect "user_ca.pub restored" cmp -s /etc/ssh/sshtrust/user_ca.pub /srv/uca.before
  expect "says it was restored" has /tmp/out 'secret và user_ca.pub được trả về như cũ'
  # success: the new secret replaces the old one only now, unit points at the real path
  rm -f /var/log/fake-systemd-run.log
  PIN="$FP1,$FP2" SECRET_FILE=/root/new install_env >/tmp/out 2>&1; rc=$?
  expect "retry succeeds" test $rc = 0
  expect "secret replaced after success" test "$(cat /etc/sshtrust/node-client-secret)" = newsecret
  expect "no staged secret left (success)" test "$(ls /etc/sshtrust | wc -l)" = 1
  expect "trial used the STAGED file, not the real path" grep -q 'SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret\.' /var/log/fake-systemd-run.log
  expect "unit points at the real path" has /etc/systemd/system/sshtrust-node.service.d/10-config.conf 'SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret"'
}
s_l4_fresh_fail() {
  install_env SSHTRUST_SERVER=wrong-name >/tmp/out 2>&1; local rc=$?
  expect "trial fails" test $rc != 0
  expect "no secret left" test ! -e /etc/sshtrust/node-client-secret
  expect "no staged secret left" test -z "$(ls /etc/sshtrust 2>/dev/null)"
  expect "no user_ca.pub left" test ! -e /etc/ssh/sshtrust/user_ca.pub
}
# ---- L-5: .prev handling
s_l5_prev_cases() {
  install_env >/tmp/out 2>&1
  local good; good=$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}')
  # (c) .prev left by an interrupted run is kept, never overwritten by a copy of the current binary
  cp /usr/local/bin/sshtrust-node /usr/local/bin/sshtrust-node.prev && echo marker >>/usr/local/bin/sshtrust-node.prev
  local prev; prev=$(sha256sum /usr/local/bin/sshtrust-node.prev | awk '{print $1}')
  for a in amd64 arm64; do echo junk2 >>/dist/sshtrust-node-linux-$a; done
  (cd /dist && sha256sum sshtrust-node-linux-amd64 sshtrust-node-linux-arm64 >SHA256SUMS)
  install_env SSHTRUST_SERVER=wrong-name >/tmp/out 2>&1; local rc=$?
  expect "trial fails" test $rc != 0
  expect "warns about the leftover .prev" has /tmp/out 'Còn /usr/local/bin/sshtrust-node.prev'
  expect "failed trial restores from the kept .prev" test "$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}')" = "$prev"
  # success afterwards: new binary in place, .prev gone
  cp /usr/local/bin/sshtrust-node /usr/local/bin/sshtrust-node.prev
  install_env >/tmp/out 2>&1; rc=$?
  expect "success" test $rc = 0
  expect ".prev removed after success" test ! -e /usr/local/bin/sshtrust-node.prev
  # (b) a symlink at .prev is not followed
  printf 'victim' >/root/victim
  ln -s /root/victim /usr/local/bin/sshtrust-node.prev
  install_env >/tmp/out 2>&1; rc=$?
  expect "success with a symlink .prev" test $rc = 0
  expect "symlink target untouched" test "$(cat /root/victim)" = victim
  expect ".prev gone" test ! -e /usr/local/bin/sshtrust-node.prev
}
s_l5_backup_failure_dies() {
  install_env >/tmp/out 2>&1
  local good; good=$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}')
  # (a) .prev cannot be created (a directory in the way): die BEFORE touching the running binary
  mkdir /usr/local/bin/sshtrust-node.prev
  for a in amd64 arm64; do echo junk3 >>/dist/sshtrust-node-linux-$a; done
  (cd /dist && sha256sum sshtrust-node-linux-amd64 sshtrust-node-linux-arm64 >SHA256SUMS)
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "running binary untouched" test "$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}')" = "$good"
  expect "binary still exists" test -x /usr/local/bin/sshtrust-node
  expect "the directory was not removed by cleanup" test -d /usr/local/bin/sshtrust-node.prev
}
# ---- L3
s_l3_uninstall_order() {
  install_env >/tmp/out 2>&1
  : >/var/log/fake-systemctl.log
  ARGS=--uninstall install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "drop-in removed" test ! -e /etc/ssh/sshd_config.d/00-sshtrust.conf
  local r d
  r=$(grep -n 'reload ssh' /var/log/fake-systemctl.log | head -1 | cut -d: -f1)
  d=$(grep -n 'disable --now sshtrust-node' /var/log/fake-systemctl.log | head -1 | cut -d: -f1)
  expect "sshd reloaded BEFORE node disabled ($r < $d)" test -n "$r" -a -n "$d" -a "$r" -lt "$d"
}
s_l3_uninstall_broken_sshd() {
  install_env >/tmp/out 2>&1
  : >/var/log/fake-systemctl.log
  echo 'NoSuchDirective yes' >>/etc/ssh/sshd_config
  ARGS=--uninstall install_env >/tmp/out 2>&1; local rc=$?
  expect "refused" test $rc != 0
  expect "explains the risk" has /tmp/out 'SSHTRUST_FORCE=1'
  expect "node not disabled" hasnt /var/log/fake-systemctl.log 'disable'
  expect "drop-in kept" test -e /etc/ssh/sshd_config.d/00-sshtrust.conf
  expect "binary kept" test -e /usr/local/bin/sshtrust-node
  SSHTRUST_FORCE=1 ARGS=--uninstall install_env >/tmp/out 2>&1; rc=$?
  expect "FORCE proceeds" test $rc = 0
  expect "FORCE: node removed" test ! -e /usr/local/bin/sshtrust-node
  expect "FORCE: sshd not reloaded" hasnt /var/log/fake-systemctl.log 'reload ssh'
}
s_la_uninstall_reload_fail() {
  install_env >/tmp/out 2>&1
  : >/var/log/fake-systemctl.log
  touch /srv/reload_fail
  ARGS=--uninstall install_env >/tmp/out 2>&1; local rc=$?
  expect "reload failure -> exit non-zero" test $rc != 0
  expect "node NOT disabled" hasnt /var/log/fake-systemctl.log 'disable'
  expect "drop-in restored" test -e /etc/ssh/sshd_config.d/00-sshtrust.conf
  expect "binary kept" test -e /usr/local/bin/sshtrust-node
  expect "message explains" has /tmp/out 'KHÔNG tắt node'
  SSHTRUST_FORCE=1 ARGS=--uninstall install_env >/tmp/out 2>&1; rc=$?
  expect "FORCE proceeds" test $rc = 0
  expect "FORCE: node removed" test ! -e /usr/local/bin/sshtrust-node
}
# ---- 429 (lead request)
s_dl_429() {
  pkill -f fake_ca.py; sleep 0.5; FAKE_429=1 python3 -I /opt/fake_ca.py & sleep 1
  : >/srv/dl_hits
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "prints Retry-After seconds" has /tmp/out 'Đợi 7 giây'
  expect "summary line (last) names step and fix" grep -qE '^✘ LỖI ở bước Tải sshtrust-node: .+ — đợi 7 giây rồi chạy lại' <(tail -n 1 /tmp/out)
  expect "exactly one download attempt" test "$(wc -l </srv/dl_hits)" = 1
  untouched
}

# ======================================================================================
# One-command installer: OS detection, session mode, concise output, inline sshd mode, SELinux
# ======================================================================================
os_id() { sed -n 's/^ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release | head -n 1; }
SESSION_SECRET='Sess1onSecret-0123456789abcdef.xyz~+='
DROPIN=/etc/ssh/sshd_config.d/00-sshtrust.conf
UNITCFG=/etc/systemd/system/sshtrust-node.service.d/10-config.conf
# session_script <secret> [only3]: install-node.sh with the placeholders replaced the way the CA does
# for /i/<token> (six) or /install.sh (only3: the client id, server and secret stay as the marker).
session_script() {
  local sec=$1 mode=${2:-six}
  sed -e 's|@@CA_URL@@|http://127.0.0.1:8080|g' -e 's|@@TOKEN_URL@@|http://127.0.0.1:8080/token|g' -e "s|@@USER_CA_FP@@|$FP1|g" $INST >/tmp/session.sh
  if [ "$mode" != only3 ]; then
    sed -i -e 's|@@CLIENT_ID@@|sshtrust-node-db1|g' -e 's|@@SERVER@@|db1|g' -e "s|@@CLIENT_SECRET@@|$sec|g" /tmp/session.sh
  fi
}
# session_run [VAR=val ...]: run the generated script like a user would (no variables, no arguments);
# only the dev-only http switch is added because the fake CA has no TLS.
session_run() {
  env SSHTRUST_INSECURE_DEV=1 SSHTRUST_VERBOSE="${VERBOSE-0}" "$@" bash /tmp/session.sh $ARGS
}
last_line() { tail -n 1 "$1"; }
no_include_sshd() { # sshd that does not know Include + a config without it (a Match block follows)
  touch /srv/no_include
  grep -v '^Include' /srv/sshd_config.pristine >/etc/ssh/sshd_config
  printf 'Match User bob\n  X11Forwarding no\n' >>/etc/ssh/sshd_config
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
}

# ---- B: operating system
s_os_line() {
  ARGS=--dry-run VERBOSE=0 install_env >/tmp/out 2>&1
  local first id; first=$(head -n 1 /tmp/out); id=$(os_id)
  expect "first line is the OS line" grep -qE '^Hệ điều hành: .+ \((apt|dnf|yum)\), kiến trúc (amd64|arm64) — ' <<<"$first"
  case $id in
    ubuntu | rocky | almalinux | rhel | centos) expect "$id: 'được hỗ trợ'" grep -q 'được hỗ trợ$' <<<"$first" ;;
    *) expect "$id: 'CHƯA kiểm thử'" grep -q 'CHƯA kiểm thử' <<<"$first" ;;
  esac
  expect "exactly one OS line" test "$(grep -c '^Hệ điều hành:' /tmp/out)" = 1
  echo "    ($first)"
}
s_os_release_variants() {
  cp /etc/os-release /srv/os-release.orig
  try() { # try <ID> <ID_LIKE> <VERSION_ID> <NAME> <regex for the rest of the line>
    printf 'ID=%s\nID_LIKE="%s"\nVERSION_ID="%s"\nNAME="%s"\n' "$1" "$2" "$3" "$4" >/etc/os-release
    ARGS=--dry-run VERBOSE=0 install_env >/tmp/out 2>&1
    expect "$4 $3: $5" grep -qE "^Hệ điều hành: $4 $3 .*$5" /tmp/out
  }
  try rocky 'rhel centos fedora' 9.4 'Rocky Linux' 'được hỗ trợ$'
  try rocky 'rhel centos fedora' 8.10 'Rocky Linux' 'được hỗ trợ$'
  try almalinux 'rhel centos fedora' 9.3 AlmaLinux 'được hỗ trợ$'
  try ubuntu debian 20.04 Ubuntu 'được hỗ trợ$'
  try ubuntu debian 24.04 Ubuntu 'được hỗ trợ$'
  try ubuntu debian 18.04 Ubuntu 'CHƯA kiểm thử'
  try rocky 'rhel centos fedora' 10.0 'Rocky Linux' 'CHƯA kiểm thử'
  try debian '' 12 'Debian GNU/Linux' 'CHƯA kiểm thử'
  try fedora '' 40 Fedora 'CHƯA kiểm thử'
  rm -f /etc/os-release; cp /srv/os-release.orig /etc/os-release
}
s_deps_autoinstall() {
  # ssh-keygen (openssh-client|openssh-clients) is missing: the installer must install it itself
  if have_cmd dpkg; then dpkg --force-depends -r openssh-client >/dev/null 2>&1; else rpm -e --nodeps openssh-clients openssh >/dev/null 2>&1; fi # RHEL: ssh-keygen is in 'openssh'; openssh-clients pulls it in
  expect "ssh-keygen really gone before the run" test ! -x /usr/bin/ssh-keygen
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "says what it installs" grep -qE 'Cài gói bằng (apt|dnf|yum): openssh-clients?' /tmp/out
  expect "ssh-keygen is back" test -x /usr/bin/ssh-keygen
  expect "installed" has /tmp/out '✔ CÀI XONG'
}
s_deps_no_deps() {
  if have_cmd dpkg; then dpkg --force-depends -r openssh-client >/dev/null 2>&1; else rpm -e --nodeps openssh-clients openssh >/dev/null 2>&1; fi # RHEL: ssh-keygen is in 'openssh'; openssh-clients pulls it in
  SSHTRUST_NO_DEPS=1 VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "summary names the step and the tool" grep -qE '^✘ LỖI ở bước Kiểm tra hệ thống: Thiếu: ssh-keygen' <(last_line /tmp/out)
  expect "ssh-keygen was NOT installed" test ! -x /usr/bin/ssh-keygen
  expect "nothing installed" test ! -e /usr/local/bin/sshtrust-node
}
have_cmd() { command -v "$1" >/dev/null 2>&1; }
s_fail_no_sshd() {
  mv /opt/stubs/sshd /opt/stubs/sshd.x; mv /usr/sbin/sshd /usr/sbin/sshd.x
  VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  mv /usr/sbin/sshd.x /usr/sbin/sshd; mv /opt/stubs/sshd.x /opt/stubs/sshd
  expect "exit non-zero" test $rc != 0
  expect "summary is the last line, step + cause + fix" grep -qE '^✘ LỖI ở bước Kiểm tra hệ thống: Không tìm thấy sshd.* — cài OpenSSH server' <(last_line /tmp/out)
  expect "does not install openssh-server by itself" test ! -e /usr/local/bin/sshtrust-node
}

# ---- C: output
s_concise_output() {
  useradd -m alice
  VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  local i
  for i in 1 3 4 5 6 7 8 10 11 12 13; do expect "step $i on one line" grep -qE "^\[$i/13\] .+ \.\.\. ok$" /tmp/out; done
  # step 2 carries the (dev-only) http warning, which interrupts the line; step 9 (host certificate)
  # carries the "host CA not pinned" warning because this run does not pin it
  expect "step 2 present" grep -qE '^\[2/13\] Đọc cấu hình \.\.\.' /tmp/out
  expect "host certificate step is listed" grep -qE '^\[9/13\] Cấp host certificate' /tmp/out
  expect "host certificate step warns that the host CA is not pinned" has /tmp/out 'Host CA CHƯA ghim' 
  expect "no per-step detail by default" hasnt /tmp/out 'Linux/'
  expect "no 'cùng nguồn' note in default output" hasnt /tmp/out 'cùng nguồn'
  expect "result line" has /tmp/out '✔ CÀI XONG: db1 (sshtrust-node-db1)'
  expect "checklist: node active" has /tmp/out '✔ sshtrust-node đang chạy (active)'
  expect "checklist: sync" has /tmp/out '✔ đồng bộ với CA ok'
  expect "checklist: sshd trusts the CA" has /tmp/out '✔ sshd tin User CA'
  expect "checklist: KRL" has /tmp/out '✔ KRL hợp lệ'
  expect "checklist: principals" has /tmp/out '✔ principals: 1 tài khoản đã nhận'
  expect "no missing-account warning (alice exists)" hasnt /tmp/out 'Chưa có tài khoản Unix'
  expect "short output" test "$(wc -l </tmp/out)" -le 32
  expect "to-do block only has what is left" test "$(grep -cE '^  [0-9]+\. ' /tmp/out)" = 1
  sed -n '1,2p;$p' /tmp/out | sed 's/^/    | /'
}
s_fail_block() {
  VERBOSE=0 install_env SSHTRUST_SERVER=wrong-name >/tmp/out 2>&1; local rc=$?
  expect "trial_sync failure: exit non-zero" test $rc != 0
  expect "last line is the ✘ summary with step, cause and fix" grep -qE '^✘ LỖI ở bước Chạy thử đồng bộ với CA: .+ — .+' <(last_line /tmp/out)
  expect "detailed hints kept above" has /tmp/out "Client Keycloak 'sshtrust-node-db1'"
  expect "no success block" hasnt /tmp/out '✔ CÀI XONG'
  PIN="SHA256:short" VERBOSE=0 install_env >/tmp/out 2>&1; rc=$?
  expect "die(): exit non-zero" test $rc != 0
  expect "die(): tied to the current step" grep -qE '^✘ LỖI ở bước Đọc cấu hình: Vân tay User CA phải có dạng' <(last_line /tmp/out)
  expect "die(): full message kept above the summary" has /tmp/out 'LỖI: Vân tay User CA phải có dạng'
  # /install.sh style script (client id/server/secret still markers) with nothing set
  session_script x only3
  env -u SSHTRUST_CLIENT_ID SSHTRUST_INSECURE_DEV=1 SSHTRUST_VERBOSE=0 bash /tmp/session.sh >/tmp/out 2>&1; rc=$?
  expect "generic script without client id: exit non-zero" test $rc != 0
  expect "generic script: says so" grep -qE '^✘ LỖI ở bước Đọc cấu hình: Thiếu client ID' <(last_line /tmp/out)
}

# ---- A: session mode
s_session_ok() {
  printf '%s' "$SESSION_SECRET" >/srv/expect_secret
  printf '%s' "$SESSION_SECRET" >/root/.needle
  session_script "$SESSION_SECRET"
  session_run >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "result line uses the embedded server/client" has /tmp/out '✔ CÀI XONG: db1 (sshtrust-node-db1)'
  expect "secret file 0600 root" test "$(stat -c '%a %u' /etc/sshtrust/node-client-secret)" = "600 0"
  expect "stored secret is the embedded one (CA accepted it)" test "$(cat /etc/sshtrust/node-client-secret)" = "$SESSION_SECRET"
  expect "secret not in the output" bash -c '! grep -qF -f /root/.needle /tmp/out'
  expect "secret not in unit/drop-ins/sshd config" bash -c '! grep -rqF -f /root/.needle /etc/systemd /etc/ssh'
  expect "default SHIP=1" has $UNITCFG 'SSHTRUST_SHIP_LOGINS=1'
  expect "default HARDEN=0" bash -c "! grep -rq 'PasswordAuthentication no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/00-sshtrust.conf 2>/dev/null"
  expect "no 'secret from env' warning" hasnt /tmp/out 'SSHTRUST_CLIENT_SECRET đã được đặt'
  expect "no prompt" hasnt /tmp/out 'Nhập client secret'
  expect "principals were synced" test -f /etc/ssh/sshtrust/principals/alice
  expect "unit points at the secret file" has $UNITCFG 'SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret'
}
s_session_secret_leak() {
  printf '%s' "$SESSION_SECRET" >/srv/expect_secret
  printf '%s' "$SESSION_SECRET" >/root/.needle
  session_script "$SESSION_SECRET"
  # a watcher samples argv and environment of every process while the installer runs
  : >/tmp/leaks; rm -f /tmp/watch_stop
  ( while [ ! -e /tmp/watch_stop ]; do
      for p in /proc/[0-9]*; do
        if grep -qaF -f /root/.needle "$p/cmdline" "$p/environ" 2>/dev/null; then printf '%s %s\n' "$p" "$(tr '\0' ' ' <"$p/cmdline" 2>/dev/null | cut -c1-60)" >>/tmp/leaks; fi
      done
      sleep 0.03
    done ) &
  local w=$!
  # positive control: the watcher must see a secret that IS in an argv
  bash -c 'sleep 1; :' x "$SESSION_SECRET" &
  sleep 0.6
  expect "watcher works (sees a secret placed in argv)" test -s /tmp/leaks
  sleep 1
  : >/tmp/leaks
  session_run >/tmp/out 2>&1; local rc=$?
  touch /tmp/watch_stop; wait "$w" 2>/dev/null
  expect "install ok" test $rc = 0
  expect "no process had the secret in argv/environ during the install" test ! -s /tmp/leaks
  [ ! -s /tmp/leaks ] || sed 's/^/    leak: /' /tmp/leaks
  expect "secret not in log files" bash -c '! grep -rqF -f /root/.needle /var/log 2>/dev/null'
  expect "secret not in the fake systemctl/systemd-run logs" bash -c '! grep -qF -f /root/.needle /var/log/fake-systemctl.log /var/log/fake-systemd-run.log 2>/dev/null'
  expect "only the secret file holds it under /etc" test "$(grep -rlF -f /root/.needle /etc | tr '\n' ' ')" = "/etc/sshtrust/node-client-secret "
}
s_session_dry_run() {
  # A /i/ script is single use and carries the secret: --dry-run/--uninstall are refused BEFORE it is read
  printf '%s' "$SESSION_SECRET" >/root/.needle
  session_script "$SESSION_SECRET"
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  local flag rc
  for flag in --dry-run --uninstall; do
    ARGS=$flag VERBOSE=0 session_run >/tmp/out 2>&1; rc=$?
    expect "$flag: refused (exit non-zero)" test $rc != 0
    expect "$flag: summary names the cause and /install.sh" grep -qE '^✘ LỖI ở bước khởi động: Link /i/<token> chỉ dùng để cài thật.*/install\.sh.* — ' <(last_line /tmp/out)
    expect "$flag: says the link is used up, the Keycloak secret is unchanged and a new command is needed" grep -q 'Secret của node trên Keycloak KHÔNG đổi' /tmp/out
    expect "$flag: no secret in the output" bash -c '! grep -qF -f /root/.needle /tmp/out'
    expect "$flag: no OS line / no step ran" hasnt /tmp/out '[1/13]'
  done
  untouched
  # the generic script (no embedded secret) still does --dry-run
  session_script x only3
  env SSHTRUST_INSECURE_DEV=1 SSHTRUST_VERBOSE=0 SSHTRUST_CLIENT_ID=sshtrust-node-db1 SSHTRUST_CLIENT_SECRET_FILE=/root/secret SSHTRUST_SERVER=db1 bash /tmp/session.sh --dry-run >/tmp/out 2>&1; rc=$?
  expect "generic /install.sh script: --dry-run works" test $rc = 0
  expect "generic: dry-run summary" has /tmp/out '✔ DRY-RUN XONG'
}
s_session_xtrace() {
  printf '%s' "$SESSION_SECRET" >/srv/expect_secret
  printf '%s' "$SESSION_SECRET" >/root/.needle
  session_script "$SESSION_SECRET"
  bash -x /tmp/session.sh >/tmp/out 2>&1 </dev/null; local rc=$?
  expect "bash -x: refused" test $rc != 0
  expect "bash -x: says xtrace" has /tmp/out 'xtrace'
  expect "bash -x: the secret never reaches the trace" bash -c '! grep -qF -f /root/.needle /tmp/out'
  expect "bash -x: nothing installed" test ! -e /etc/sshtrust
  env SHELLOPTS=xtrace SSHTRUST_INSECURE_DEV=1 bash /tmp/session.sh >/tmp/out 2>&1 </dev/null; rc=$?
  expect "SHELLOPTS=xtrace: refused" test $rc != 0
  expect "SHELLOPTS=xtrace: says xtrace" has /tmp/out 'xtrace'
  expect "SHELLOPTS=xtrace: secret not in the trace" bash -c '! grep -qF -f /root/.needle /tmp/out'
  expect "SHELLOPTS=xtrace: nothing installed" test ! -e /etc/sshtrust
}
s_session_file_warn() {
  printf '%s' "$SESSION_SECRET" >/srv/expect_secret
  session_script "$SESSION_SECRET"
  VERBOSE=0 session_run >/tmp/out 2>&1; local rc=$?
  expect "run from a file: still installs" test $rc = 0
  expect "run from a file: big warning to delete it" grep -q 'CHỨA SECRET của node và đang chạy từ file /tmp/session.sh' /tmp/out
  env SSHTRUST_INSECURE_DEV=1 SSHTRUST_VERBOSE=0 bash </tmp/session.sh >/tmp/out 2>&1; rc=$?
  expect "run from stdin (curl | bash): installs" test $rc = 0
  expect "run from stdin: no file warning" hasnt /tmp/out 'CHỨA SECRET'
}
s_session_trial_fail() {
  printf '%s' "$SESSION_SECRET" >/srv/expect_secret
  session_script "$SESSION_SECRET"
  session_run >/tmp/out 2>&1
  local bin_sha cfg_sha; bin_sha=$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}'); cfg_sha=$(sha256sum /etc/ssh/sshd_config | awk '{print $1}')
  # The CA rotated the secret again, but this script carries a wrong one: trial fails
  printf '%s' 'RotatedSecret-9876543210fedcba' >/srv/expect_secret
  session_script 'WrongSecret-0000000000000000'
  VERBOSE=0 session_run >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "✘ summary names the step (last line)" grep -qE '^✘ LỖI ở bước Chạy thử đồng bộ với CA: ' <(last_line /tmp/out)
  expect "wrong secret not in the output" hasnt /tmp/out 'WrongSecret-0000000000000000'
  expect "session note: the link is used up, Keycloak secret unchanged, new command needed" grep -q 'link này đã dùng. Secret của node trên Keycloak KHÔNG đổi' /tmp/out
  expect "session: never tells the user to re-run the same command" hasnt /tmp/out 'chạy lại đúng lệnh cài'
  expect "session: summary points to a new command" grep -q 'tạo lệnh cài MỚI trong admin portal' <(last_line /tmp/out)
  expect "running node's secret file untouched" test "$(cat /etc/sshtrust/node-client-secret)" = "$SESSION_SECRET"
  expect "no staged secret left" test "$(ls -A /etc/sshtrust)" = node-client-secret
  expect "binary untouched" test "$(sha256sum /usr/local/bin/sshtrust-node | awk '{print $1}')" = "$bin_sha"
  expect "sshd_config untouched" test "$(sha256sum /etc/ssh/sshd_config | awk '{print $1}')" = "$cfg_sha"
  session_script 'RotatedSecret-9876543210fedcba'
  session_run >/tmp/out 2>&1; rc=$?
  expect "retry with the right secret works" test $rc = 0
  expect "new secret replaced the old one" test "$(cat /etc/sshtrust/node-client-secret)" = RotatedSecret-9876543210fedcba
}
s_session_override() {
  printf '%s' "$SESSION_SECRET" >/srv/expect_secret
  session_script "$SESSION_SECRET"
  session_run SSHTRUST_SHIP_LOGINS=0 SSHTRUST_HARDEN=1 >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "SSHTRUST_SHIP_LOGINS overrides the session default" has $UNITCFG 'SSHTRUST_SHIP_LOGINS=0'
  expect "SSHTRUST_HARDEN overrides the session default" grep -rqx 'PasswordAuthentication no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/00-sshtrust.conf
  expect "hardening reminder in the to-do list" has /tmp/out 'phiên MỚI'
}

# ---- C: Unix accounts of the principals files
s_acct_missing_warn() {
  VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0 (warning only)" test $rc = 0
  expect "warning names the account" has /tmp/out 'Chưa có tài khoản Unix cho: alice'
  expect "success block still printed" has /tmp/out '✔ CÀI XONG'
  expect "to-do item names the account" has /tmp/out 'Tạo tài khoản Unix còn thiếu: alice'
}
s_acct_present_ok() {
  useradd -m alice
  VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "no warning" hasnt /tmp/out 'Chưa có tài khoản Unix'
  expect "principals line" has /tmp/out '✔ principals: 1 tài khoản đã nhận'
}

# ---- systemd 239 (Rocky 8), socket activation (Ubuntu 22.10+), SELinux
s_systemd239() {
  echo 'systemd 239 (239-58.el8)' >/srv/systemd_version
  rm -f /var/log/fake-systemd-run.log
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0 via the fallback trial run" test $rc = 0
  expect "fallback announced (outside the sandbox)" has /tmp/out 'NGOÀI sandbox'
  expect "systemd-run not used" test ! -s /var/log/fake-systemd-run.log
  expect "service installed" test -e /etc/systemd/system/sshtrust-node.service
  expect "principals synced by the fallback" test -f /etc/ssh/sshtrust/principals/alice
}
s_socket_activation() {
  touch /srv/sshd_inactive /srv/socket_active
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "no reload of the inactive service" hasnt /var/log/fake-systemctl.log 'reload ssh'
  expect "explains socket activation" has /tmp/out 'socket activation'
}
s_selinux() {
  echo Enforcing >/srv/selinux
  printf 'type=AVC msg=audit(1700000000.1:99): avc:  denied  { read } for  pid=1 comm="sshd" name="user_ca.pub"\n' >/srv/ausearch
  VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0 (AVC is a warning)" test $rc = 0
  expect "restorecon ran on /etc/ssh/sshtrust" grep -q 'restorecon -R /etc/ssh/sshtrust' /var/log/fake-restorecon.log
  expect "restorecon ran on the binary" grep -q 'restorecon -R /usr/local/bin/sshtrust-node' /var/log/fake-restorecon.log
  expect "restorecon ran on the secret dir" grep -q 'restorecon -R /etc/sshtrust' /var/log/fake-restorecon.log
  expect "AVC reported" has /tmp/out 'SELinux (Enforcing) vừa chặn'
  expect "AVC in the to-do list" has /tmp/out 'Xử lý các AVC'
  # not enforcing: no AVC lookup noise, restorecon still (Permissive) / not at all (Disabled)
  : >/srv/selinux; : >/srv/ausearch; rm -f /var/log/fake-restorecon.log
  VERBOSE=0 install_env >/tmp/out 2>&1; rc=$?
  expect "Disabled: exit 0" test $rc = 0
  expect "Disabled: no restorecon" test ! -e /var/log/fake-restorecon.log
  expect "Disabled: no AVC text" hasnt /tmp/out 'SELinux'
}

# ---- B: sshd without Include (OpenSSH < 8.2, Rocky 8): inline block
s_inline_mode() {
  no_include_sshd
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "announces inline mode" has /tmp/out 'chế độ inline'
  expect "block is the first line" test "$(head -n 1 /etc/ssh/sshd_config)" = '# BEGIN sshtrust'
  expect "exactly one BEGIN/END pair" test "$(grep -c '^# BEGIN sshtrust$' /etc/ssh/sshd_config)$(grep -c '^# END sshtrust$' /etc/ssh/sshd_config)" = 11
  expect "block has the directives" grep -qx 'TrustedUserCAKeys /etc/ssh/sshtrust/user_ca.pub' /etc/ssh/sshd_config
  expect "block precedes the first Match" test "$(grep -n '^# END sshtrust$' /etc/ssh/sshd_config | cut -d: -f1)" -lt "$(grep -n '^Match' /etc/ssh/sshd_config | head -n 1 | cut -d: -f1)"
  expect "no drop-in written" test ! -e $DROPIN
  expect "no Include line inserted" bash -c "! grep -qE '^[[:space:]]*Include' /etc/ssh/sshd_config"
  expect "backup made" test -e /etc/ssh/sshd_config.sshtrust-bak
  expect "effective TrustedUserCAKeys (real sshd -T)" sh -c "sshd -T | grep -qix 'trustedusercakeys /etc/ssh/sshtrust/user_ca.pub'"
  expect "effective RevokedKeys" sh -c "sshd -T | grep -qix 'revokedkeys /etc/ssh/sshtrust/revoked.krl'"
  expect "sshd reloaded once" test "$(grep -c 'systemctl reload ssh' /var/log/fake-systemctl.log)" = 1
  expect "result says sshd trusts the CA" has /tmp/out '✔ sshd tin User CA'
  # second run: nothing changes, no reload
  cp /etc/ssh/sshd_config /srv/sshd_config.after; : >/var/log/fake-systemctl.log
  install_env >/tmp/out 2>&1; rc=$?
  expect "re-run exit 0" test $rc = 0
  expect "re-run leaves sshd_config byte for byte" cmp -s /etc/ssh/sshd_config /srv/sshd_config.after
  expect "re-run: still one block" test "$(grep -c '^# BEGIN sshtrust$' /etc/ssh/sshd_config)" = 1
  expect "re-run: no reload (nothing changed)" hasnt /var/log/fake-systemctl.log 'reload ssh'
  # uninstall removes the block and restores the original text
  ARGS=--uninstall install_env >/tmp/out 2>&1; rc=$?
  expect "uninstall exit 0" test $rc = 0
  expect "uninstall: block gone" hasnt /etc/ssh/sshd_config '# BEGIN sshtrust'
  expect "uninstall: sshd_config back to the original, byte for byte" cmp -s /etc/ssh/sshd_config /srv/sshd_config.cur
  expect "uninstall: node removed" test ! -e /usr/local/bin/sshtrust-node
  expect "uninstall: sshd reloaded before the node was disabled" test "$(grep -n 'reload ssh' /var/log/fake-systemctl.log | head -n 1 | cut -d: -f1)" -lt "$(grep -n 'disable --now sshtrust-node' /var/log/fake-systemctl.log | head -n 1 | cut -d: -f1)"
}
s_inline_dry() {
  no_include_sshd
  ARGS=--dry-run install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "plan mentions inline mode" has /tmp/out 'sshd không hiểu Include'
  expect "plan prints the block" has /tmp/out '# BEGIN sshtrust'
  expect "sshd_config untouched" cmp -s /etc/ssh/sshd_config /srv/sshd_config.cur
  expect "nothing installed" test ! -e /usr/local/bin/sshtrust-node
}
s_inline_rollback() {
  no_include_sshd
  echo 'NoSuchDirective yes' >>/etc/ssh/sshd_config
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero ('sshd -t' fails after the insert)" test $rc != 0
  expect "says rolled back" has /tmp/out 'khôi phục cấu hình sshd như cũ'
  expect "summary names the step" grep -qE '^✘ LỖI ở bước Cấu hình sshd: ' <(last_line /tmp/out)
  expect "sshd_config restored byte for byte" cmp -s /etc/ssh/sshd_config /srv/sshd_config.cur
  expect "no drop-in" test ! -e $DROPIN
  expect "sshd not reloaded" hasnt /var/log/fake-systemctl.log 'reload ssh'
}
s_inline_bad_block() {
  no_include_sshd
  printf '# BEGIN sshtrust\nLogLevel DEBUG\n' >>/etc/ssh/sshd_config
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  VERBOSE=0 install_env >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "stops BEFORE anything is installed" grep -qE '^✘ LỖI ở bước Kiểm tra thiết lập sshd sẵn có: ' <(last_line /tmp/out)
  untouched
}
s_inline_migrate() {
  # first an inline install; then the same machine gets an sshd that knows Include
  no_include_sshd
  rm -f /etc/ssh/sshd_config.d/*.conf # distro files there (Rocky: 50-redhat.conf) would trip the stale-file guard once Include is inserted
  install_env >/tmp/out 2>&1
  expect "inline install ok" grep -q '^# BEGIN sshtrust$' /etc/ssh/sshd_config
  rm -f /srv/no_include
  install_env >/tmp/out 2>&1; local rc=$?
  expect "migration run exit 0" test $rc = 0
  expect "old inline block removed" hasnt /etc/ssh/sshd_config '# BEGIN sshtrust'
  expect "Include inserted" has /etc/ssh/sshd_config 'Include /etc/ssh/sshd_config.d/*.conf'
  expect "drop-in written" test -e $DROPIN
  expect "effective config still right" sh -c "sshd -T | grep -qix 'trustedusercakeys /etc/ssh/sshtrust/user_ca.pub'"
}

# ---- host certificate (SSHTRUST_HOST_CERT, default on)
HC=/etc/ssh/sshtrust/ssh_host_ecdsa_key-cert.pub
HK=/etc/ssh/ssh_host_ecdsa_key
HCN=db1.test.internal
hits() { if [ -f /srv/hostsign_hits ]; then wc -l </srv/hostsign_hits | tr -d ' '; else echo 0; fi; }
s_hostcert_ok() {
  touch /srv/real_sshd
  install_env SSHTRUST_HOST_NAMES=$HCN SSHTRUST_HOST_CA_FINGERPRINT="$HFP" >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "success banner" has /tmp/out '✔ CÀI XONG: db1'
  expect "cert file 0644 root" test "$(stat -c '%a %u' $HC)" = "644 0"
  ssh-keygen -L -f $HC >/tmp/cert.txt
  expect "it is a host certificate" has /tmp/cert.txt 'host certificate'
  expect "principal is exactly the requested name" grep -qE "^ +$HCN\$" /tmp/cert.txt
  expect "signed by the host CA" has /tmp/cert.txt "$HFP"
  expect "certifies the server's ECDSA host key" has /tmp/cert.txt "$(ssh-keygen -l -E sha256 -f $HK.pub | awk '{print $2}')"
  expect "drop-in has HostCertificate" has $DROPIN "HostCertificate $HC"
  expect "no HostKey line (sshd keeps its default host keys)" hasnt $DROPIN 'HostKey '
  expect "sshd -T: HostCertificate effective" sh -c "sshd -T | grep -qix 'hostcertificate $HC'"
  expect "sshd -T: the other host keys are still offered" sh -c "sshd -T | grep -qi 'hostkey /etc/ssh/ssh_host_ed25519_key' && sshd -T | grep -qi 'hostkey /etc/ssh/ssh_host_rsa_key'"
  expect "service config enables the renewal" has $UNITCFG 'SSHTRUST_HOST_CERT=1'
  expect "service config carries the names" has $UNITCFG "SSHTRUST_HOST_NAMES=$HCN"
  expect "service config carries the host CA pin" has $UNITCFG "SSHTRUST_HOST_CA_FINGERPRINT=$HFP"
  expect "one request to the CA, for the configured name" test "$(hits)" = 1 -a "$(cat /srv/hostsign_hits)" = "$HCN"
  expect "the trial run did not depend on the host certificate" hasnt <(sed -n 1p /var/log/fake-systemd-run.log) 'SSHTRUST_HOST_CERT'
  expect "the certificate run left sshd's reload to the installer" has <(sed -n 2p /var/log/fake-systemd-run.log) 'SSHTRUST_HOST_CERT_RELOAD_CMD=none'
  expect "sshd reloaded exactly once (by the installer)" test "$(grep -c 'systemctl reload ssh' /var/log/fake-systemctl.log)" = 1
  expect "summary line" has /tmp/out '✔ host certificate P-256 đã cấp và bật trong sshd'
  expect "the installer's own live check saw the certificate" has /tmp/out 'sshd đang trình chứng chỉ host'
  # End to end: a real sshd with the written configuration presents the certificate, and an ssh client
  # that trusts only the host CA accepts it (it gets as far as user authentication).
  /usr/sbin/sshd -D -o Port=2299 -o ListenAddress=127.0.0.1 &
  local sp=$!
  sleep 1
  ssh -v -p 2299 -o HostKeyAlgorithms=ecdsa-sha2-nistp256-cert-v01@openssh.com -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o ConnectTimeout=5 nobody@127.0.0.1 true >/tmp/scan 2>&1
  expect "a client that accepts only certificates sees the P-256 host certificate" has /tmp/scan 'Server host certificate: ecdsa-sha2-nistp256-cert-v01@openssh.com'
  expect "the presented certificate is the one the CA signed (same serial)" has /tmp/scan 'serial 7'
  printf '@cert-authority %s %s\n' "$HCN" "$(cut -d' ' -f1,2 /srv/host_ca.pub)" >/tmp/kh
  ssh -p 2299 -o HostKeyAlias=$HCN -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes \
    -o ConnectTimeout=5 -o PreferredAuthentications=publickey nobody@127.0.0.1 true >/tmp/ssh.out 2>&1
  expect "client trusting only the host CA gets past host verification" has /tmp/ssh.out 'Permission denied'
  expect "no host key verification failure" hasnt /tmp/ssh.out 'verification failed'
  kill $sp 2>/dev/null
  if [ -f /run/sshd.pid ]; then kill "$(cat /run/sshd.pid)" 2>/dev/null; fi
}
s_hostcert_denied() {
  touch /srv/hostsign_deny
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "install still succeeds" test $rc = 0
  expect "success banner" has /tmp/out '✔ CÀI XONG: db1'
  expect "the CA was asked once" test "$(hits)" = 1
  expect "warns that the CA refused (403)" has /tmp/out 'CA TỪ CHỐI cấp host certificate'
  expect "tells the admin to fix the server hostname / allowed patterns (policy.host_allow; no policy.hosts entry required)" has /tmp/out 'policy.host_allow'
  expect "says no CA restart is needed for server edits" has /tmp/out 'không cần khởi động lại CA'
  expect "points to the admin portal allowed-hostname section (no CA restart) and the YAML alternative" has /tmp/out 'thêm mẫu trong admin portal (mục hostname được phép), có hiệu lực ngay, không cần khởi động lại CA'
  expect "says only YAML edits need a CA restart" has /tmp/out 'chỉ đổi YAML mới cần khởi động lại CA'
  expect "no stale claim that host_allow changes need a CA restart" hasnt /tmp/out 'Chỉ khi đổi host_allow mới cần'
  expect "offers SSHTRUST_HOST_NAMES as the alternative" has /tmp/out 'SSHTRUST_HOST_NAMES=<hostname của server trong CA>'
  expect "still prints the policy.hosts template for an older CA, with the exact name" grep -q "hostnames: \[\"$HCN\"\]" /tmp/out
  expect "shows the CA's own reason" has /tmp/out 'nằm ngoài policy.host_allow của CA'
  expect "no certificate file" test ! -e $HC
  expect "drop-in has NO HostCertificate" hasnt $DROPIN 'HostCertificate'
  expect "service is not told to renew" hasnt $UNITCFG 'SSHTRUST_HOST_CERT'
  expect "sshd -t passes" sshd -t
  expect "sshd -T has no HostCertificate" sh -c "! sshd -T | grep -qi '^hostcertificate'"
  expect "user CA still effective" sh -c "sshd -T | grep -qix 'trustedusercakeys /etc/ssh/sshtrust/user_ca.pub'"
  expect "summary says the host certificate is not on" has /tmp/out '! host certificate CHƯA bật'
  expect "summary asks for a matching server hostname within the allowed patterns" has /tmp/out 'Host certificate: trong admin portal, hostname của server'
  expect "summary mentions the portal allowed-hostname section" has /tmp/out 'mục hostname được phép'
  expect "no host certificate renewal noise in the service check" hasnt /tmp/out '✘ LỖI'
}
s_hostcert_denied_ca_name() {
  # CA >= 0.7.0: no SSHTRUST_HOST_NAMES; the node asks for the server's hostname from the CA and the
  # refusal message names exactly that name (not the machine's hostname).
  printf 'DB1.From-CA.Internal.\n' >/srv/principals_hostname
  touch /srv/hostsign_deny
  install_env >/tmp/out 2>&1; local rc=$?
  expect "install still succeeds" test $rc = 0
  expect "the CA was asked once, for the name from the CA (normalized)" test "$(hits)" = 1 -a "$(cat /srv/hostsign_hits)" = db1.from-ca.internal
  expect "warning names the name the node asked for" has /tmp/out "CA TỪ CHỐI cấp host certificate cho 'db1.from-ca.internal'"
  expect "guidance asks to compare the server hostname with that name" has /tmp/out 'hostname BẰNG tên máy này xin (db1.from-ca.internal)'
  expect "no HostCertificate" hasnt $DROPIN 'HostCertificate'
  expect "service not told to renew" hasnt $UNITCFG 'SSHTRUST_HOST_CERT'
}
s_hostcert_name_from_ca() {
  # CA >= 0.7.0 reports the server's hostname: the node asks for exactly it without SSHTRUST_HOST_NAMES.
  printf 'DB1.From-CA.Internal.\n' >/srv/principals_hostname
  install_env SSHTRUST_HOST_CA_FINGERPRINT="$HFP" >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "success banner" has /tmp/out '✔ CÀI XONG: db1'
  expect "one request, for the CA's hostname (normalized), not the machine's" test "$(hits)" = 1 -a "$(cat /srv/hostsign_hits)" = db1.from-ca.internal
  ssh-keygen -L -f $HC >/tmp/cert.txt
  expect "principal is exactly the CA's hostname" grep -qE '^ +db1\.from-ca\.internal$' /tmp/cert.txt
  expect "no other principal" test "$(sed -n '/Principals:/,/Critical Options:/p' /tmp/cert.txt | grep -cE '^ +[a-z0-9.-]+$')" = 1
  expect "drop-in has HostCertificate" has $DROPIN "HostCertificate $HC"
  expect "service config does not pin the names (the node follows the CA)" hasnt $UNITCFG 'SSHTRUST_HOST_NAMES'
  expect "service config enables the renewal" has $UNITCFG 'SSHTRUST_HOST_CERT=1'
  expect "summary line" has /tmp/out '✔ host certificate P-256 đã cấp và bật trong sshd'
}
s_hostcert_ca_fail() {
  touch /srv/hostsign_fail
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "install still succeeds" test $rc = 0
  expect "says it could not get a certificate (not a 403)" has /tmp/out 'Không xin được host certificate từ CA (không phải lỗi 403)'
  expect "no certificate, no HostCertificate" test ! -e $HC -a "$(grep -c HostCertificate $DROPIN)" = 0
}
s_hostcert_pin_mismatch() {
  # A pin that is not the host CA's: the node refuses the certificate (nothing written), the install goes on without it.
  install_env SSHTRUST_HOST_NAMES=$HCN SSHTRUST_HOST_CA_FINGERPRINT="$FP1" >/tmp/out 2>&1; local rc=$?
  expect "install still succeeds" test $rc = 0
  expect "the node reported the rejection" has /tmp/out 'not in the pinned host CA fingerprints'
  expect "no certificate written" test ! -e $HC
  expect "no HostCertificate in sshd" hasnt $DROPIN 'HostCertificate'
}
s_hostcert_creates_key() {
  local ed; ed=$(sha256sum /etc/ssh/ssh_host_ed25519_key | awk '{print $1}')
  rm -f $HK $HK.pub
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "the ECDSA host key was created" test -f $HK
  expect "key is private (0600 root)" test "$(stat -c '%a %u' $HK)" = "600 0"
  expect "key is ECDSA P-256" grep -qE '^256 .*\(ECDSA\)$' <(ssh-keygen -l -f $HK.pub)
  expect "other host keys untouched" test "$(sha256sum /etc/ssh/ssh_host_ed25519_key | awk '{print $1}')" = "$ed"
  expect "certificate issued for the new key" has <(ssh-keygen -L -f $HC) "$(ssh-keygen -l -E sha256 -f $HK.pub | awk '{print $2}')"
}
s_hostcert_wrong_key() {
  rm -f $HK $HK.pub
  ssh-keygen -q -t ecdsa -b 384 -N '' -f $HK
  local before; before=$(sha256sum $HK | awk '{print $1}')
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "says the key is not P-256" has /tmp/out 'không phải ECDSA P-256'
  expect "names the way out" has /tmp/out 'SSHTRUST_HOST_CERT=0'
  expect "the host key is never overwritten" test "$(sha256sum $HK | awk '{print $1}')" = "$before"
  expect "no request to the CA" test "$(hits)" = 0
  untouched
  # With the feature off the same machine installs fine, no step for it, no request, no directive.
  VERBOSE=0 install_env SSHTRUST_HOST_CERT=0 >/tmp/out 2>&1; rc=$?
  expect "SSHTRUST_HOST_CERT=0: exit 0" test $rc = 0
  expect "SSHTRUST_HOST_CERT=0: 12 steps" has /tmp/out '[12/12]'
  expect "SSHTRUST_HOST_CERT=0: no request" test "$(hits)" = 0
  expect "SSHTRUST_HOST_CERT=0: no HostCertificate" hasnt $DROPIN 'HostCertificate'
  expect "SSHTRUST_HOST_CERT=0: summary says off" has /tmp/out 'host certificate tắt (SSHTRUST_HOST_CERT=0)'
  expect "SSHTRUST_HOST_CERT=0: the P-384 key is still untouched" test "$(sha256sum $HK | awk '{print $1}')" = "$before"
}
s_hostcert_explicit_hostkeys() {
  # sshd lists host keys explicitly, without the ECDSA one: a HostKey line is added (union), none lost.
  printf 'HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_rsa_key\n' >>/etc/ssh/sshd_config
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "drop-in adds the ECDSA HostKey" has $DROPIN "HostKey $HK"
  expect "drop-in has HostCertificate" has $DROPIN "HostCertificate $HC"
  expect "all three keys are offered" sh -c "sshd -T | grep -ci '^hostkey ' | grep -qx 3"
  local sum; sum=$(sha256sum $DROPIN | awk '{print $1}')
  : >/var/log/fake-systemctl.log
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; rc=$?
  expect "re-run exit 0" test $rc = 0
  expect "re-run: same drop-in (our own HostKey line is not mistaken for the admin's)" test "$(sha256sum $DROPIN | awk '{print $1}')" = "$sum"
  expect "re-run: no new CA request (certificate still fresh)" test "$(hits)" = 1
  expect "re-run: sshd not reloaded" hasnt /var/log/fake-systemctl.log 'reload ssh'
}
s_hostcert_explicit_has_ecdsa() {
  printf 'HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey %s\n' $HK >>/etc/ssh/sshd_config
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "no extra HostKey line" hasnt $DROPIN 'HostKey '
  expect "HostCertificate effective" sh -c "sshd -T | grep -qix 'hostcertificate $HC'"
}
s_hostcert_foreign() {
  echo 'HostCertificate /etc/ssh/their-cert.pub' >>/etc/ssh/sshd_config
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "install succeeds" test $rc = 0
  expect "warns about the existing HostCertificate" has /tmp/out 'sshd đã có HostCertificate khác'
  expect "no request" test "$(hits)" = 0
  expect "no HostCertificate of ours" hasnt $DROPIN 'HostCertificate'
  expect "their HostCertificate is the effective one" sh -c "sshd -T | grep -qix 'hostcertificate /etc/ssh/their-cert.pub'"
}
s_hostcert_rerun() {
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1
  local c1 d1; c1=$(sha256sum $HC | awk '{print $1}'); d1=$(sha256sum $DROPIN | awk '{print $1}')
  : >/var/log/fake-systemctl.log
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "re-run exit 0" test $rc = 0
  expect "certificate untouched (fresh, no new request)" test "$(sha256sum $HC | awk '{print $1}')" = "$c1" -a "$(hits)" = 1
  expect "drop-in unchanged" test "$(sha256sum $DROPIN | awk '{print $1}')" = "$d1"
  expect "sshd not reloaded when nothing changed" hasnt /var/log/fake-systemctl.log 'reload ssh'
  # The CA now refuses, but the certificate on disk is still fresh: nothing is lost.
  touch /srv/hostsign_deny
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; rc=$?
  expect "re-run with a refusing CA: exit 0" test $rc = 0
  expect "fresh certificate kept and still enabled" test -f $HC -a "$(grep -c HostCertificate $DROPIN)" = 1
}
s_hostcert_uninstall() {
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1
  expect "installed with HostCertificate" has $DROPIN 'HostCertificate'
  local k; k=$(sha256sum $HK | awk '{print $1}')
  ARGS=--uninstall install_env >/tmp/out 2>&1; local rc=$?
  expect "uninstall exit 0" test $rc = 0
  expect "drop-in removed (and with it HostCertificate)" test ! -e $DROPIN
  expect "sshd -T has no HostCertificate" sh -c "! sshd -T | grep -qi '^hostcertificate'"
  expect "host key kept, unchanged" test "$(sha256sum $HK | awk '{print $1}')" = "$k"
  expect "the certificate file is kept (in /etc/ssh/sshtrust)" test -f $HC
  expect "says the host key is never removed" has /tmp/out 'KHÔNG bao giờ bị installer xóa'
}
s_hostcert_dry() {
  rm -f $HK $HK.pub
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  ARGS=--dry-run install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "plans the host key" has /tmp/out 'bảo đảm có khóa host ECDSA P-256'
  expect "plans the certificate request" has /tmp/out "xin chứng chỉ từ CA"
  expect "plans HostCertificate in the drop-in" has /tmp/out "HostCertificate $HC"
  expect "host key NOT created" test ! -e $HK
  expect "no request" test "$(hits)" = 0
  untouched
}
s_hostcert_bad_names() {
  cp /etc/ssh/sshd_config /srv/sshd_config.cur
  install_env 'SSHTRUST_HOST_NAMES=a b' >/tmp/out 2>&1; local rc=$?
  expect "exit non-zero" test $rc != 0
  expect "says why" has /tmp/out 'SSHTRUST_HOST_NAMES'
  install_env 'SSHTRUST_HOST_NAMES=*.example.com' >/tmp/out 2>&1; rc=$?
  expect "wildcard refused" test $rc != 0
  install_env SSHTRUST_HOST_CA_FINGERPRINT=nonsense >/tmp/out 2>&1; rc=$?
  expect "bad host CA fingerprint refused" test $rc != 0
  untouched
}
s_hostcert_default_name_and_pin_warning() {
  install_env >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "unpinned host CA is warned about" has /tmp/out 'Host CA CHƯA ghim'
  # The fake CA answers like a CA older than 0.7.0 here (no servers[].hostname): fallback to os.Hostname().
  expect "the CA was asked for the machine's hostname (fallback: the CA reported none)" test "$(cat /srv/hostsign_hits)" = "$(uname -n | tr 'A-Z' 'a-z')"
  expect "service config does not invent host names" hasnt $UNITCFG 'SSHTRUST_HOST_NAMES'
}
s_hostcert_inline() {
  no_include_sshd
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "exit 0" test $rc = 0
  expect "inline block carries HostCertificate" has <(sed -n '/^# BEGIN sshtrust$/,/^# END sshtrust$/p' /etc/ssh/sshd_config) "HostCertificate $HC"
  expect "sshd -T: HostCertificate effective" sh -c "sshd -T | grep -qix 'hostcertificate $HC'"
  local sum; sum=$(sha256sum /etc/ssh/sshd_config | awk '{print $1}')
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1
  expect "re-run: sshd_config unchanged (our block is not read as the admin's HostCertificate)" test "$(sha256sum /etc/ssh/sshd_config | awk '{print $1}')" = "$sum"
  expect "re-run: no foreign-certificate warning" hasnt /tmp/out 'sshd đã có HostCertificate khác'
}
s_hostcert_sshd_t_fails() {
  # sshd -t fails as soon as HostCertificate is in the config: the install must not fail for an optional
  # feature. It rolls back, writes the config again without HostCertificate and takes SSHTRUST_HOST_CERT
  # out of the service configuration (and restarts the node).
  touch /srv/sshd_t_hostcert_fail
  install_env SSHTRUST_HOST_NAMES=$HCN >/tmp/out 2>&1; local rc=$?
  expect "install still succeeds" test $rc = 0
  expect "success banner" has /tmp/out '✔ CÀI XONG: db1'
  expect "says it went on without HostCertificate" has /tmp/out "'sshd -t' báo lỗi khi có HostCertificate"
  expect "drop-in has no HostCertificate" hasnt $DROPIN 'HostCertificate'
  expect "drop-in has no HostKey" hasnt $DROPIN 'HostKey'
  expect "sshd -t passes now" sshd -t
  expect "user CA still effective" sh -c "sshd -T | grep -qix 'trustedusercakeys /etc/ssh/sshtrust/user_ca.pub'"
  expect "service config no longer asks for host certificates" hasnt $UNITCFG 'SSHTRUST_HOST_CERT'
  expect "service config no longer carries the names" hasnt $UNITCFG 'SSHTRUST_HOST_NAMES'
  expect "the other settings stay" has $UNITCFG 'SSHTRUST_SHIP_LOGINS=1'
  expect "node restarted twice (install, then after dropping the variables)" test "$(grep -c 'restart sshtrust-node' /var/log/fake-systemctl.log)" = 2
  expect "summary says the host certificate is not on" has /tmp/out '! host certificate CHƯA bật'
  expect "sshd reloaded once" test "$(grep -c 'systemctl reload ssh' /var/log/fake-systemctl.log)" = 1
}

setup
"s_$1"
printf '%s: %s failure(s)\n' "$1" "$FAILS"
[ "$FAILS" = 0 ]
