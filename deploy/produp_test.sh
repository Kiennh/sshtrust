#!/bin/sh
# produp_test.sh: chạy THẬT `make prod-check`, `make prod-up`, `make prod-build` với tổ hợp biến môi trường shell khác
# .env (R3-02) và với ca.yaml khác nhau (R3-05). Không cần Docker: `docker` giả đứng đầu PATH ghi SSHTRUST_SITE,
# SSHTRUST_HTTP_BIND và dòng lệnh vào log. Các trường hợp phải dừng TRƯỚC khi gọi docker thì log phải rỗng.
# Môi trường make được dựng lại bằng `env -i` để không rò biến từ shell của người chạy. Chạy qua `make check-install`.
#
# R4-01: recipe của make chạy bằng SHELL (mặc định /bin/sh = dash trên Debian/Ubuntu). Suite được chạy LẠI với từng
# shell có sẵn (/bin/sh, /bin/dash, bash) bằng biến SHELL=... trên dòng lệnh make; shell nào thiếu thì in thông báo bỏ qua.
# Mọi shell đều phải xanh.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)" || exit 1

# Vòng ngoài: không có PRODUP_SHELL thì chạy lại chính script với từng shell. Vòng trong: PRODUP_SHELL đã đặt.
if [ -z "${PRODUP_SHELL:-}" ]; then
  bash_bin="$(command -v bash 2>/dev/null || true)"
  outer_rc=0
  ran=0
  for cand in /bin/sh /bin/dash "$bash_bin"; do
    if [ -z "$cand" ] || [ ! -x "$cand" ]; then
      echo "produp_test: bỏ qua shell '${cand:-bash}' (không tìm thấy trên máy này)." >&2
      continue
    fi
    echo "produp_test: chạy với SHELL=$cand"
    PRODUP_SHELL="$cand" sh "$0" || outer_rc=1
    ran=$((ran + 1))
  done
  [ "$ran" -gt 0 ] || { echo "produp_test: không có shell nào để chạy." >&2; exit 1; }
  [ "$outer_rc" = 0 ] || exit 1
  echo "produp_test: OK (mọi shell)"
  exit 0
fi

tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT
make_bin="$(command -v make)" || { echo "produp_test: thiếu make" >&2; exit 1; }

mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<'EOF'
#!/bin/sh
printf 'site=%s bind=%s args=%s\n' "${SSHTRUST_SITE:-}" "${SSHTRUST_HTTP_BIND:-}" "$*" >>"$PRODUP_LOG"
EOF
chmod +x "$tmp/bin/docker"

# File .env giả. Chỉ giá trị không có khoảng trắng; SSHTRUST_HTTP_BIND/SSHTRUST_SITE được thêm tùy case.
common='SSHTRUST_REGISTRY=reg.example.invalid/ns
POSTGRES_PASSWORD=Pw0123456789abcdef
KEYCLOAK_ISSUER=https://sso.example.com/realms/evg
ADMIN_CLIENT_ID=sshtrust-admin
ADMIN_GROUP=/sshtrust/admins'
printf '%s\nSSHTRUST_SITE=trust.example.com\nSSHTRUST_HTTP_BIND=0.0.0.0\n' "$common" >"$tmp/env_host_any.env"
printf '%s\nSSHTRUST_SITE=:80\nSSHTRUST_HTTP_BIND=127.0.0.1\n' "$common" >"$tmp/env_80_loop.env"
printf '%s\nSSHTRUST_SITE=:80\n' "$common" >"$tmp/env_80_nobind.env"
printf '%s\nSSHTRUST_SITE=:80\nSSHTRUST_HTTP_BIND=0.0.0.0\n' "$common" >"$tmp/env_80_bad.env"
printf '%s\nSSHTRUST_HTTP_BIND=0.0.0.0\n' "$common" >"$tmp/env_nosite.env"
printf '%s\nSSHTRUST_SITE=trust.example.com\n' "$common" >"$tmp/env_host_nobind.env"
printf '%s\nSSHTRUST_SITE=trust.example.com\nSSHTRUST_HTTP_BIND=0.0.0.0\n' "$(printf '%s' "$common" | sed 's|^ADMIN_GROUP=.*|ADMIN_GROUP=/a;b|')" >"$tmp/env_bad_group.env"
printf '%s\nSSHTRUST_SITE=trust.example.com\nSSHTRUST_HTTP_BIND=0.0.0.0\n' "$(printf '%s' "$common" | sed 's|^ADMIN_CLIENT_ID=.*|ADMIN_CLIENT_ID=a;b|')" >"$tmp/env_bad_client.env"

# ca.yaml giả: đủ khóa cho các kiểm tra; biến thể lỗi thay một dòng.
ca_ok_body='listen: ":8443"
http:
  trusted_proxies: ["198.18.250.2/32"]
cors_origins: []
public_url: "https://trust.example.com"
node_dist_dir: /opt/sshtrust/dist
'
printf '%s' "$ca_ok_body" >"$tmp/ca_ok.yaml"
printf '%s' "$ca_ok_body" | sed 's|trusted_proxies: \["198.18.250.2/32"\]|trusted_proxies: []|' >"$tmp/ca_tp_empty.yaml"
printf '%s' "$ca_ok_body" | sed '/trusted_proxies/d' >"$tmp/ca_tp_missing.yaml"
printf '%s' "$ca_ok_body" | sed 's|trusted_proxies: \["198.18.250.2/32"\]|trusted_proxies: ["10.9.9.9/32"]|' >"$tmp/ca_tp_other.yaml"
printf '%s' "$ca_ok_body" | sed 's|^cors_origins: \[\]|cors_origins: ["https://admin.example.com"]|' >"$tmp/ca_cors.yaml"
printf '%s' "$ca_ok_body" | sed 's|^public_url: .*|public_url: "https://other.example.com"|' >"$tmp/ca_pub_other.yaml"
# node_dist_dir (image CA, /opt/sshtrust/dist): ca.yaml bản cũ trỏ /dist (mount đã bỏ), hoặc bật public_url mà thiếu dòng này.
printf '%s' "$ca_ok_body" | sed 's|^node_dist_dir: .*|node_dist_dir: /dist|' >"$tmp/ca_dist_old.yaml"
printf '%s' "$ca_ok_body" | sed '/^node_dist_dir:/d' >"$tmp/ca_dist_missing.yaml"

rc=0
name=""
fail() {
  echo "produp_test: $name: $*" >&2
  rc=1
}

# run NAME WANT_RC SHELL_ENV ENV_FILE CA_FILE TARGET [THAM_SỐ_MAKE...]
# SHELL_ENV: "VAR=val ..." (không khoảng trắng trong giá trị) đưa vào môi trường của make; "-" = không có.
run() {
  name="$1"
  want="$2"
  senv="$3"
  envf="$4"
  caf="$5"
  target="$6"
  shift 6
  [ "$senv" = - ] && senv=""
  : >"$tmp/docker.log"
  # shellcheck disable=SC2086
  env -i PATH="$tmp/bin:/usr/bin:/bin" PRODUP_LOG="$tmp/docker.log" $senv \
    "$make_bin" -C "$root" "$target" SHELL="$PRODUP_SHELL" PROD_ENV="$envf" PROD_CA="$caf" "$@" >"$tmp/out.log" 2>&1
  got=$?
  # make trả 2 khi recipe lỗi: "fail" nghĩa là khác 0 (không ràng buộc mã cụ thể).
  if [ "$want" = fail ]; then
    [ "$got" != 0 ] || { fail "rc 0, cần lỗi"; sed 's/^/  | /' "$tmp/out.log" >&2; }
  elif [ "$got" != "$want" ]; then
    fail "rc $got, cần $want"
    sed 's/^/  | /' "$tmp/out.log" >&2
  fi
}
has() {
  grep -F -q -- "$1" "$tmp/docker.log" || fail "thiếu '$1' trong lệnh docker: $(cat "$tmp/docker.log")"
}
hasnot() {
  if grep -F -q -- "$1" "$tmp/docker.log"; then fail "docker nhận '$1' nhưng không được phép"; fi
}
nodocker() {
  [ ! -s "$tmp/docker.log" ] || fail "docker đã được gọi dù kiểm tra phải dừng: $(cat "$tmp/docker.log")"
}
outhas() {
  grep -F -q -- "$1" "$tmp/out.log" || fail "thiếu thông điệp '$1'"
}

# --- prod-up: shell và .env ---
run "up host, không export" 0 - "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-up
has "site=trust.example.com bind=0.0.0.0"
has "up -d"

# .env đè biến shell (cùng shell với compose): compose nhận đúng giá trị .env, không phải 0.0.0.0 của shell.
run "up :80 .env 127.0.0.1, shell export 0.0.0.0" 0 "SSHTRUST_HTTP_BIND=0.0.0.0" "$tmp/env_80_loop.env" "$tmp/ca_ok.yaml" prod-up
has "site=:80 bind=127.0.0.1"
hasnot "bind=0.0.0.0"

# .env thiếu BIND, shell export 0.0.0.0 với :80: phải bị chặn trước docker.
run "up :80 không BIND, shell export 0.0.0.0" fail "SSHTRUST_HTTP_BIND=0.0.0.0" "$tmp/env_80_nobind.env" "$tmp/ca_ok.yaml" prod-up
nodocker

# Cùng tình huống nhưng bind truyền trên dòng lệnh make.
run "up :80 không BIND, make SSHTRUST_HTTP_BIND=0.0.0.0" fail - "$tmp/env_80_nobind.env" "$tmp/ca_ok.yaml" prod-up SSHTRUST_HTTP_BIND=0.0.0.0
nodocker

# .env có sẵn :80 + 0.0.0.0 bị chặn.
run "up :80 + 0.0.0.0 trong .env" fail - "$tmp/env_80_bad.env" "$tmp/ca_ok.yaml" prod-up
nodocker

# :80 không BIND, không export gì: mặc định 127.0.0.1.
run "up :80 không BIND, không export" 0 - "$tmp/env_80_nobind.env" "$tmp/ca_ok.yaml" prod-up
has "site=:80 bind=127.0.0.1"

# hostname không BIND, shell export 0.0.0.0: hostname cho phép IPv4 bất kỳ.
run "up hostname không BIND, shell 0.0.0.0" 0 "SSHTRUST_HTTP_BIND=0.0.0.0" "$tmp/env_host_nobind.env" "$tmp/ca_ok.yaml" prod-up
has "site=trust.example.com bind=0.0.0.0"

# shell export SITE=:80 nhưng .env đặt hostname: .env thắng, compose dùng hostname đã kiểm.
run "up shell SITE=:80, .env hostname" 0 "SSHTRUST_SITE=:80 SSHTRUST_HTTP_BIND=127.0.0.1" "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-up
has "site=trust.example.com bind=0.0.0.0"
hasnot "site=:80"

# SITE không có ở đâu: dừng.
run "up thiếu SITE" fail - "$tmp/env_nosite.env" "$tmp/ca_ok.yaml" prod-up
nodocker

# --- R3-05: ca.yaml ---
run "up ca.yaml thiếu trusted_proxies" fail - "$tmp/env_host_any.env" "$tmp/ca_tp_missing.yaml" prod-up
nodocker
run "up ca.yaml trusted_proxies rỗng" fail - "$tmp/env_host_any.env" "$tmp/ca_tp_empty.yaml" prod-up
nodocker
run "up ca.yaml trusted_proxies IP khác" fail - "$tmp/env_host_any.env" "$tmp/ca_tp_other.yaml" prod-up
nodocker
run "prod-check ca.yaml thiếu trusted_proxies" fail - "$tmp/env_host_any.env" "$tmp/ca_tp_missing.yaml" prod-check
outhas "trusted_proxies phải chứa"

run "prod-check cors_origins không rỗng: cảnh báo" 0 - "$tmp/env_host_any.env" "$tmp/ca_cors.yaml" prod-check
outhas "cors_origins không rỗng"
run "prod-check node_dist_dir /dist (ca.yaml cũ): lỗi" fail - "$tmp/env_host_any.env" "$tmp/ca_dist_old.yaml" prod-check
outhas "node_dist_dir phải là /opt/sshtrust/dist"
run "prod-check public_url bật, thiếu node_dist_dir: lỗi" fail - "$tmp/env_host_any.env" "$tmp/ca_dist_missing.yaml" prod-check
outhas "thiếu node_dist_dir"
run "up ca.yaml node_dist_dir cũ: không gọi docker" fail - "$tmp/env_host_any.env" "$tmp/ca_dist_old.yaml" prod-up
nodocker
run "prod-check node_dist_dir đúng: hợp lệ" 0 - "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-check
run "prod-check public_url khác SITE: cảnh báo" 0 - "$tmp/env_host_any.env" "$tmp/ca_pub_other.yaml" prod-check
outhas "public_url phải là https://trust.example.com"
run "prod-check hợp lệ không gọi docker" 0 - "$tmp/env_80_loop.env" "$tmp/ca_ok.yaml" prod-check
nodocker

# --- R6-01: thứ tự migrate. Log docker phải có đúng 3 lệnh: up postgres --wait, exec migrate, up -d (toàn bộ) ---
# order3: kiểm từng dòng của docker.log theo thứ tự (dòng = một lệnh docker).
order3() {
  [ "$(wc -l <"$tmp/docker.log" | tr -d ' ')" = 3 ] || { fail "up cần đúng 3 lệnh docker, có: $(cat "$tmp/docker.log")"; return; }
  sed -n 1p "$tmp/docker.log" | grep -F -q -- "up -d --wait postgres" || fail "lệnh 1 phải là 'up -d --wait postgres'"
  sed -n 2p "$tmp/docker.log" | grep -F -q -- "exec -T postgres sshtrust-migrate" || fail "lệnh 2 phải là migrate trong container postgres"
  sed -n 3p "$tmp/docker.log" | grep -q ' up -d$' || fail "lệnh 3 phải là 'up -d' (toàn bộ, sau migrate)"
}
run "up thứ tự postgres -> migrate -> up" 0 - "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-up
order3
run "migrate: chỉ postgres và migrate, không up toàn bộ" 0 - "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-migrate
[ "$(wc -l <"$tmp/docker.log" | tr -d ' ')" = 2 ] || fail "prod-migrate cần đúng 2 lệnh docker: $(cat "$tmp/docker.log")"
sed -n 1p "$tmp/docker.log" | grep -F -q -- "up -d --wait postgres" || fail "prod-migrate: lệnh 1 phải là 'up -d --wait postgres'"
sed -n 2p "$tmp/docker.log" | grep -F -q -- "exec -T postgres sshtrust-migrate" || fail "prod-migrate: lệnh 2 phải là migrate"
run "migrate: env thiếu BIND :80 bị chặn trước docker" fail - "$tmp/env_80_nobind.env" "$tmp/ca_ok.yaml" prod-migrate SSHTRUST_HTTP_BIND=0.0.0.0
nodocker
run "up: không migrate khi kiểm lỗi" fail - "$tmp/env_80_bad.env" "$tmp/ca_ok.yaml" prod-up
nodocker

# --- R6-04 (CA reviewer): POSTGRES_PASSWORD ghép vào DSN, chỉ A-Za-z0-9 >= 16 ---
printf '%s\nSSHTRUST_SITE=trust.example.com\nSSHTRUST_HTTP_BIND=0.0.0.0\n' "$(printf '%s' "$common" | sed 's|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=ab/cdefghijklmnopq|')" >"$tmp/env_pg_slash.env"
printf '%s\nSSHTRUST_SITE=trust.example.com\nSSHTRUST_HTTP_BIND=0.0.0.0\n' "$(printf '%s' "$common" | sed 's|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=short1|')" >"$tmp/env_pg_short.env"
run "up POSTGRES_PASSWORD có / (DSN)" fail - "$tmp/env_pg_slash.env" "$tmp/ca_ok.yaml" prod-up
nodocker
run "prod-check POSTGRES_PASSWORD ngắn" fail - "$tmp/env_pg_short.env" "$tmp/ca_ok.yaml" prod-check
nodocker
run "migrate POSTGRES_PASSWORD có /" fail - "$tmp/env_pg_slash.env" "$tmp/ca_ok.yaml" prod-migrate
nodocker

# --- prod-build: allowlist và quote ---
run "build hợp lệ" 0 "ADMIN_CA_URL=https://ca.example.com" "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-build
has "VITE_OIDC_CLIENT_ID=sshtrust-admin"
has "VITE_CA_URL=https://ca.example.com"
run "build ADMIN_CA_URL có nháy kép" fail 'ADMIN_CA_URL=https://x"y' "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-build
nodocker
# ADMIN_GROUP và ADMIN_CLIENT_ID nằm trong .env (prod-build nạp .env đè shell): giá trị xấu phải nằm trong file.
run "build ADMIN_GROUP có ; (trong .env)" fail - "$tmp/env_bad_group.env" "$tmp/ca_ok.yaml" prod-build
nodocker
run "build ADMIN_CLIENT_ID có ; (trong .env)" fail - "$tmp/env_bad_client.env" "$tmp/ca_ok.yaml" prod-build
nodocker
run "build ADMIN_ELEVATED_CLIENT_ID có \$" fail 'ADMIN_ELEVATED_CLIENT_ID=a$b' "$tmp/env_host_any.env" "$tmp/ca_ok.yaml" prod-build
nodocker

if [ "$rc" = 0 ]; then
  echo "produp_test: OK (SHELL=$PRODUP_SHELL)"
fi
exit $rc
