#!/bin/sh
# E2E thật (chạy tay, cần Docker và `make dev-keys`): OpenSSH thật + `sshtrust-node exec` + ssh client có chứng chỉ
# ký bằng khóa CA dev. Kiểm: force-command, source-address, luật tham số (enum, regex, thừa/thiếu, ký tự lạ, không
# shell), max_runtime, quyền sở hữu profil, ForceCommand ghi đè (và check-sshd báo), dòng audit khớp dòng đăng nhập sshd,
# profil pty: client ngắt giữa chừng thì lệnh dừng, không còn tiến trình con, audit có dòng start và dòng kết thúc.
# KHÔNG bao phủ: CA (cấp chứng chỉ từ token workload), Keycloak, node đồng bộ profil từ CA (có test ở internal/node).
#   sh deploy/workload/e2e.sh        # in từng ca, mã thoát 0 khi tất cả đạt
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CA_KEY=$ROOT/deploy/dev-secrets/user_ca
[ -f "$CA_KEY" ] || { echo "thiếu $CA_KEY: chạy make dev-keys" >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo "cần Docker" >&2; exit 2; }

ID=$$
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sshtrust-e2e.XXXXXX")
NET=sshtrust-e2e-$ID
SRV=sshtrust-e2e-srv-$ID
IMG=sshtrust-e2e:$ID
SUBNET=10.77.0.0/24
SRV_IP=10.77.0.10
CLIENT_CIDR=$SUBNET
OTHER_CIDR=10.88.0.0/24
KEYID=wl-e2e-test@0123456789abcdef
CNAME=sshtrust-e2e-tty-$ID

cleanup() {
  docker rm -f "$CNAME" "$SRV" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker image rm -f "$IMG" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "ok    $*"; }
bad() { fail=$((fail + 1)); echo "FAIL  $*"; }

# 1. sshtrust-node tĩnh đúng kiến trúc của Docker, image, mạng, server.
case $(docker info --format '{{.Architecture}}') in
  x86_64|amd64)   goarch=amd64 ;;
  aarch64|arm64)  goarch=arm64 ;;
  *) echo "kiến trúc Docker không hỗ trợ" >&2; exit 2 ;;
esac
CTX=$WORK/ctx
mkdir -p "$CTX"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -o "$CTX/sshtrust-node" ./cmd/sshtrust-node)
cp "$ROOT/deploy/workload/setup-accounts.sh" "$ROOT/deploy/workload/e2e/Dockerfile" "$ROOT/deploy/workload/e2e/entrypoint.sh" "$CTX/"
cp "$CA_KEY.pub" "$CTX/user_ca.pub"
docker build -q -t "$IMG" "$CTX" >/dev/null
docker network create --subnet "$SUBNET" "$NET" >/dev/null
docker run -d --name "$SRV" --network "$NET" --ip "$SRV_IP" "$IMG" >/dev/null
i=0
until docker exec "$SRV" nc -z 127.0.0.1 22 >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "sshd không lên:" >&2; docker logs "$SRV" >&2; exit 1; }
  sleep 1
done

# 2. Khóa client P-256 và chứng chỉ ký bằng khóa CA dev.
C=$WORK/client
mkdir -p "$C"
ssh-keygen -q -t ecdsa -b 256 -N '' -C e2e -f "$C/id"
sign() { # sign <out-name> <force-command> <source-address> [extra ssh-keygen options, e.g. -O permit-pty]
  ssh-keygen -q -s "$CA_KEY" -I "$KEYID" -n sshd-1:deploy \
    -O "force-command=$2" -O "source-address=$3" ${4:-} -V -5m:+15m "$C/id.pub"
  mv "$C/id-cert.pub" "$C/$1"
}
sign certA "sshtrust-node exec deploy-web@1" "$CLIENT_CIDR"
sign certOther "sshtrust-node exec deploy-web@1" "$OTHER_CIDR"
sign certSleep "sshtrust-node exec sleeper@1" "$CLIENT_CIDR"
# Como CA: permit-pty only when the profile declares pty.
sign certPty "sshtrust-node exec ttysleep@1" "$CLIENT_CIDR" "-O permit-pty"
sign certHead "sshtrust-node exec ttyhead@1" "$CLIENT_CIDR" "-O permit-pty"

# run_client <cert> [remote words...]: sshd gets the words as one command line, as ssh joins them.
run_client() {
  cert=$1; shift
  docker run --rm --network "$NET" --entrypoint ssh -v "$C:/c:ro" "$IMG" \
    -i /c/id -o CertificateFile="/c/$cert" -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -T \
    "deploy@$SRV_IP" "$@" 2>&1
}
# expect_refused <name> <cert> <needle> [remote words...]: exit 1 from sshtrust-node, the reason, and no "uid=" output.
expect_refused() {
  name=$1; cert=$2; needle=$3; shift 3
  rc=0; out=$(run_client "$cert" "$@") || rc=$?
  if [ "$rc" = 1 ] && printf '%s' "$out" | grep -qF -- "$needle" && ! printf '%s' "$out" | grep -q 'uid='; then
    ok "$name"
  else
    bad "$name: rc=$rc out=$out"
  fi
}

out=$(run_client certA web v1.2.3) && rc=0 || rc=$?
if [ "$rc" = 0 ] && [ "$out" = "web v1.2.3" ]; then ok "profile runs with the parameters, force-command in use"; else bad "profile run rc=$rc out=$out"; fi

expect_refused "enum value outside the list" certA "parameter value not allowed: service" api2 v1.2.3
expect_refused "shell metacharacter refused, nothing run" certA "characters or spacing not allowed" 'web;id'
expect_refused "command substitution refused" certA "characters or spacing not allowed" 'web' 'v1.2.3$(id)'
expect_refused "too few parameters" certA "too few parameters" web
expect_refused "too many parameters" certA "too many parameters" web v1.2.3 extra
expect_refused "no command at all: zero parameters for two" certA "too few parameters"
expect_refused "regex value outside the pattern" certA "parameter value not allowed: version" web 1.2.3

rc=0; out=$(run_client certOther web v1.2.3) || rc=$?
if [ "$rc" = 255 ] && ! printf '%s' "$out" | grep -q 'web v1.2.3'; then ok "source-address: client outside the CIDR is refused by sshd"; else bad "source-address rc=$rc out=$out"; fi

start=$(date +%s)
rc=0; out=$(run_client certSleep 30) || rc=$?
elapsed=$(( $(date +%s) - start ))
if [ "$rc" = 137 ] && [ "$elapsed" -lt 15 ]; then ok "max_runtime 2s kills the process group (exit 137, ${elapsed}s)"; else bad "max_runtime rc=$rc elapsed=${elapsed}s out=$out"; fi

# Profil pty: ssh -tt, the client is killed mid-run. sshd hangs up the terminal: the sleep must end (no leftover
# process), and the audit has the start line and an end line for the run.
docker run -d --name "$CNAME" --network "$NET" --entrypoint ssh -v "$C:/c:ro" "$IMG" \
  -tt -i /c/id -o CertificateFile=/c/certPty -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 \
  "deploy@$SRV_IP" 25 >/dev/null
running() { docker exec "$SRV" sh -c 'ps -o args | grep -q "^/bin/sleep 25$"'; }
i=0
until running; do
  i=$((i + 1)); [ "$i" -lt 20 ] || break
  sleep 0.5
done
if running; then
  docker kill "$CNAME" >/dev/null 2>&1 || true
  i=0
  while running && [ "$i" -lt 20 ]; do i=$((i + 1)); sleep 0.5; done
  if running; then bad "pty: the command outlived the client (sleep 25 still running)"; else ok "pty: client gone, the command ended with the terminal (no leftover process)"; fi
else
  bad "pty: the command did not start on the server"
fi
docker exec "$SRV" cat /var/log/messages >"$WORK/tty.log"
tty_lines=$(grep -F '"profile":"ttysleep"' "$WORK/tty.log" || true)
if printf '%s\n' "$tty_lines" | grep -q '"outcome":"start"' && \
   printf '%s\n' "$tty_lines" | grep -Eq '"outcome":"(ran|interrupted)"'; then
  ok "pty: audit has the start line and the end line of the run"
else
  bad "pty: audit lines missing: $tty_lines"
fi
docker rm -f "$CNAME" >/dev/null 2>&1 || true

# Terminal reading: head -n 1 reads one line from the pty and exits. A child that is not in the terminal's
# foreground gets SIGTTIN when it reads and stops until max_runtime (20 s here), so the run must end well before that.
start=$(date +%s)
rc=0; out=$(printf 'hello\n' | docker run --rm -i --network "$NET" --entrypoint ssh -v "$C:/c:ro" "$IMG" \
  -tt -i /c/id -o CertificateFile=/c/certHead -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 \
  "deploy@$SRV_IP" 2>&1) || rc=$?
elapsed=$(( $(date +%s) - start ))
if [ "$elapsed" -lt 15 ] && printf '%s' "$out" | grep -q 'hello'; then
  ok "pty: the command reads the terminal (foreground), one line in, exit ${rc} (${elapsed}s)"
else
  bad "pty: reading the terminal rc=$rc elapsed=${elapsed}s out=$out"
fi

docker exec -u root "$SRV" chown deploy /etc/sshtrust/exec.d/deploy-web@1.json
expect_refused "profile file not owned by root is refused" certA "not owned by root" web v1.2.3
docker exec -u root "$SRV" chown root /etc/sshtrust/exec.d/deploy-web@1.json

if docker exec "$SRV" sshtrust-node check-sshd -config /etc/ssh/sshd_config >/dev/null; then ok "check-sshd: clean sshd_config has no ForceCommand"; else bad "check-sshd on clean config"; fi

# ForceCommand ghi đè: sshd chạy lệnh của cấu hình thay vì profil. Đây là lý do check-sshd và cảnh báo khi khởi động có mặt.
docker exec -u root "$SRV" sh -c 'printf "Match User deploy\n  ForceCommand /bin/echo overridden\n" >> /etc/ssh/sshd_config && kill -HUP $(pidof sshd | cut -d" " -f1)'
sleep 2
out=$(run_client certA web v1.2.3) || true
if [ "$out" = overridden ]; then ok "ForceCommand in Match overrides the certificate's force-command (confirmed)"; else bad "override not observed: $out"; fi
rc=0; docker exec "$SRV" sshtrust-node check-sshd -config /etc/ssh/sshd_config >"$WORK/check.out" || rc=$?
if [ "$rc" = 1 ] && grep -q 'WARNING' "$WORK/check.out"; then ok "check-sshd reports the ForceCommand (exit 1)"; else bad "check-sshd with ForceCommand rc=$rc"; fi
docker exec -u root "$SRV" sh -c 'sed -i "/^Match User deploy/,\$d" /etc/ssh/sshd_config && kill -HUP $(pidof sshd | cut -d" " -f1)'
sleep 2
out=$(run_client certA web v1.2.3) || true
if [ "$out" = "web v1.2.3" ]; then ok "after removing the Match block the profile runs again"; else bad "after revert: $out"; fi

# Đối chiếu audit: mọi dòng exec có cặp "ip port" khớp một dòng đăng nhập của sshd (Accepted publickey ... ID wl-...).
docker exec "$SRV" cat /var/log/messages >"$WORK/messages.log"
execs=$(grep -F 'sshtrust-node.exec' "$WORK/messages.log" || true)
if printf '%s\n' "$execs" | grep -q '"outcome":"ran".*"profile":"deploy-web"' && \
   printf '%s\n' "$execs" | grep -q '"argv":\["/bin/echo","web","v1.2.3"\]'; then
  ok "audit line: profile, argv, outcome for the run"
else
  bad "audit line missing or wrong"
fi
if printf '%s\n' "$execs" | grep -qF 'web;id'; then bad "audit echoes the rejected command"; else ok "audit does not echo the rejected command"; fi
matched=0; total=0
for pair in $(printf '%s\n' "$execs" | grep -o '"client":"[^"]*"' | sed 's/"client":"//; s/"$//; s/ /_/'); do
  total=$((total + 1))
  ip=${pair%_*}; port=${pair#*_}
  if grep -qF "Accepted publickey for deploy from $ip port $port " "$WORK/messages.log" && \
     grep -F "Accepted publickey for deploy from $ip port $port " "$WORK/messages.log" | grep -qF "ID $KEYID"; then
    matched=$((matched + 1))
  fi
done
if [ "$total" -gt 0 ] && [ "$matched" = "$total" ]; then
  ok "every exec line matches its sshd login line by client address and port ($matched/$total, KeyID $KEYID)"
else
  bad "correlation: $matched of $total exec lines match a sshd login"
fi

echo "---"
echo "e2e: $pass ok, $fail failed"
[ "$fail" = 0 ]
