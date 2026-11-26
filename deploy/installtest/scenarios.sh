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
  for n in ca1 ca2 ca3; do ssh-keygen -q -t ecdsa -b 256 -N '' -C "$n" -f /srv/$n; done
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
    SSHTRUST_INSECURE_DEV=1 SSHTRUST_CLIENT_ID=sshtrust-node-db1 SSHTRUST_SERVER=db1 \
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
  expect "success banner" has /tmp/out "Hoàn tất cài sshtrust-node"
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
  expect "no 'Hoàn tất'" hasnt /tmp/out 'Hoàn tất'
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
  expect "no success banner" hasnt /tmp/out 'Hoàn tất cài sshtrust-node'
  expect "explains" has /tmp/out 'reading client secret file'
  expect "M-a: sshd NOT configured when the node is unhealthy" test ! -e /etc/ssh/sshd_config.d/00-sshtrust.conf
  expect "M-a: sshd NOT reloaded" hasnt /var/log/fake-systemctl.log 'reload ssh'
  expect "says sshd untouched" has /tmp/out 'Cấu hình sshd CHƯA bị đổi'
  : >/srv/journal.txt; touch /srv/inactive
  install_env >/tmp/out 2>&1; rc=$?
  expect "inactive unit: exit non-zero" test $rc != 0
  expect "inactive unit: no success banner" hasnt /tmp/out 'Hoàn tất cài sshtrust-node'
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
  expect "exactly one download attempt" test "$(wc -l </srv/dl_hits)" = 1
  untouched
}

setup
"s_$1"
printf '%s: %s failure(s)\n' "$1" "$FAILS"
[ "$FAILS" = 0 ]
