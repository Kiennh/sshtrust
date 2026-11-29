#!/bin/sh
# compose_prod_test.sh: kiểm TĨNH deploy/docker-compose.prod.yml (POSIX sh, không cần Docker). Chạy qua `make lint` (check-install).
#  R6-01: MỌI service có logging (driver + max-size + max-file): json-file/local không giới hạn làm đầy đĩa, và đĩa đầy
#         thì Postgres và audit device của Vault không ghi được (Vault từ chối mọi request). Service có `logging:` phải có
#         max-size và max-file ở dạng khối (không hỗ trợ flow `{...}`: parser báo thiếu nếu viết kiểu đó).
#  R6-03: postgres và vault KHÔNG có `ports:`; không service nào publish cổng 8200 (Vault chỉ đi qua mạng compose và exec).
#  R6-01 (CA tắt graceful): service ca có stop_grace_period: 30s.
#  Đầy đủ service: postgres, vault, ca, admin, caddy phải có mặt (tránh parser lặng lẽ bỏ service).
# Parser awk đơn giản (không phải YAML đầy đủ), cùng quy ước thụt lề với compose_tmpfs_test.sh; cú pháp merge/anchor/extends/
# include bị cấm bởi compose_lib.sh (R6-02). Test có fixture đỏ (mutant từ file thật) để chứng minh kiểm tra thật sự bắt lỗi.
set -u
dir="$(cd "$(dirname "$0")" && pwd)" || exit 1
prod="$dir/docker-compose.prod.yml"
tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
. "$dir/compose_lib.sh"
rc=0

# parse FILE: mỗi service một dòng "svc has_logging max_size max_file has_ports publish_8200 stop_grace".
parse() {
  awk '
    function indent(s) { match(s, /^ */); return RLENGTH }
    function flush() {
      if (svc == "") return
      printf "%s %d %d %d %d %d %s\n", svc, lg, ms, mf, pt, p8, (grace == "" ? "-" : grace)
      svc = ""
    }
    BEGIN { insvc = 0; svc = ""; blk = "" }
    {
      line = $0
      sub(/[ \t]+#.*$/, "", line)
      if (line ~ /^[ \t]*$/ || line ~ /^[ \t]*#/) next
      ind = indent(line)
      body = substr(line, ind + 1)
      if (ind == 0) { flush(); insvc = (body ~ /^services:[ \t]*$/); next }
      if (!insvc) next
      if (ind == 2) {
        flush()
        if (body ~ /^[A-Za-z0-9_.-]+:[ \t]*$/) {
          svc = body; sub(/:.*$/, "", svc)
          lg = 0; ms = 0; mf = 0; pt = 0; p8 = 0; grace = ""; blk = ""
        }
        next
      }
      if (svc == "" || ind < 4) next
      if (ind == 4) {
        blk = ""
        key = body; sub(/:.*$/, "", key)
        if (key == "logging") { lg = 1; blk = "logging" }
        if (key == "ports") { pt = 1; blk = "ports" }
        if (key == "ports" && body ~ /8200/) p8 = 1
        if (key == "stop_grace_period") {
          grace = body; sub(/^[^:]*:[ \t]*/, "", grace); gsub(/["'\'']/, "", grace)
        }
        next
      }
      if (blk == "logging") {
        if (body ~ /^max-size:/) ms = 1
        if (body ~ /^max-file:/) mf = 1
      }
      if (blk == "ports" && body ~ /8200/) p8 = 1
    }
    END { flush() }
  ' "$1"
}

# violations FILE: in mỗi vi phạm một dòng; không in gì = đạt.
violations() {
  parse "$1" | awk '
    BEGIN { n = split("postgres vault ca admin caddy", want, " ") }
    { seen[$1] = 1 }
    $2 != 1 || $3 != 1 || $4 != 1 { print $1": thiếu logging với max-size và max-file (dạng khối)" }
    ($1 == "postgres" || $1 == "vault") && $5 == 1 { print $1": không được có ports (R6-03)" }
    $6 == 1 { print $1": publish cổng 8200 (R6-03)" }
    $1 == "ca" && $7 != "30s" { print "ca: stop_grace_period phải là 30s (đang: "$7")" }
    END {
      for (i = 1; i <= n; i++) if (!(want[i] in seen)) print want[i]": thiếu service (parser không thấy)"
    }
  '
}

# expect pass|fail NAME FILE
expect() {
  want=$1; name=$2; file=$3
  bad=$(violations "$file")
  if [ "$want" = pass ] && [ -n "$bad" ]; then
    echo "compose_prod_test: $name: $bad" >&2; rc=1
  fi
  if [ "$want" = fail ] && [ -z "$bad" ]; then
    echo "compose_prod_test: $name: cần phát hiện vi phạm nhưng không thấy" >&2; rc=1
  fi
}

# 1) Cú pháp bị cấm: file thật không có.
forb=$(compose_forbidden "$prod")
[ -z "$forb" ] || { echo "compose_prod_test: cú pháp YAML bị cấm trong $prod:" >&2; echo "$forb" >&2; rc=1; }

# 2) File thật phải đạt.
expect pass real "$prod"

# 3) Mutant từ file thật: mỗi cái phải ĐỎ.
# 3a) bỏ khối logging của caddy (khối logging: và các dòng thụt sâu hơn 4).
awk '
  /^  [A-Za-z0-9_.-]+:/ { s = $0 }
  s ~ /^  caddy:/ && /^    logging:/ { skip = 1; next }
  skip && /^    [^ ]/ { skip = 0 }
  skip && /^      / { next }
  { print }' "$prod" >"$tmp/m_no_logging_caddy.yml"
expect fail mutant_no_logging_caddy "$tmp/m_no_logging_caddy.yml"

# 3b) bỏ mọi max-size.
sed '/max-size:/d' "$prod" >"$tmp/m_no_maxsize.yml"
expect fail mutant_no_maxsize "$tmp/m_no_maxsize.yml"

# 3c) max-size chỉ còn trong comment.
sed 's/^\( *\)max-size:/\1# max-size:/' "$prod" >"$tmp/m_maxsize_comment.yml"
expect fail mutant_maxsize_comment "$tmp/m_maxsize_comment.yml"

# 3d) bỏ max-file.
sed '/max-file:/d' "$prod" >"$tmp/m_no_maxfile.yml"
expect fail mutant_no_maxfile "$tmp/m_no_maxfile.yml"

# 3e) vault publish 8200 trở lại (loopback).
awk '{ print } /^  vault:[ \t]*$/ { print "    ports: [\"127.0.0.1:8200:8200\"]" }' "$prod" >"$tmp/m_vault_ports.yml"
expect fail mutant_vault_ports_8200 "$tmp/m_vault_ports.yml"

# 3f) postgres có ports (không phải 8200).
awk '{ print } /^  postgres:[ \t]*$/ { print "    ports: [\"5432:5432\"]" }' "$prod" >"$tmp/m_pg_ports.yml"
expect fail mutant_postgres_ports "$tmp/m_pg_ports.yml"

# 3g) bỏ stop_grace_period của ca, rồi đặt sai giá trị.
sed '/stop_grace_period:/d' "$prod" >"$tmp/m_no_grace.yml"
expect fail mutant_no_grace "$tmp/m_no_grace.yml"
sed 's/stop_grace_period: 30s/stop_grace_period: 1s/' "$prod" >"$tmp/m_grace_1s.yml"
expect fail mutant_grace_1s "$tmp/m_grace_1s.yml"

# 3h) thiếu service admin (đổi tên khóa).
sed 's/^  admin:/  adminx:/' "$prod" >"$tmp/m_no_admin.yml"
expect fail mutant_missing_admin "$tmp/m_no_admin.yml"

# 3i) cú pháp bị cấm trong file: phải bị compose_forbidden bắt.
sed 's/^    restart: unless-stopped$/    restart: unless-stopped\n    x-extra: \&anchor_x 1/' "$prod" >"$tmp/m_anchor.yml"
[ -n "$(compose_forbidden "$tmp/m_anchor.yml")" ] || { echo "compose_prod_test: anchor trong file không bị bắt" >&2; rc=1; }

# 4) Các dạng hợp lệ phải đạt: logging và ports ở dạng khối, cổng không phải 8200 ở service không phải postgres/vault.
cat >"$tmp/ok.yml" <<'EOF'
services:
  postgres:
    image: postgres:17
    restart: unless-stopped
    logging:
      driver: local
      options:
        max-size: "10m"
        max-file: "5"
  vault:
    image: hashicorp/vault:1.18
    restart: unless-stopped
    logging:
      driver: local
      options:
        max-size: "10m"
        max-file: "5"
  ca:
    image: x
    stop_grace_period: 30s  # CA tắt graceful
    restart: unless-stopped
    logging:
      driver: local
      options:
        max-size: "10m"
        max-file: "5"
  admin:
    image: y
    restart: unless-stopped
    logging:
      driver: local
      options:
        max-size: "10m"
        max-file: "5"
  caddy:
    image: z
    ports:
      - "127.0.0.1:8000:80"
    restart: unless-stopped
    logging:
      driver: local
      options:
        max-size: "10m"
        max-file: "5"
EOF
expect pass ok_fixture "$tmp/ok.yml"

# 5) Flow `logging: {...}` không được parser hiểu: phải báo đỏ (không để lọt).
sed 's/^    logging:$/    logging: { driver: local, options: { max-size: "10m", max-file: "5" } }/' "$tmp/ok.yml" |
  awk '/^ +(driver|options|max-size|max-file):/ { next } { print }' >"$tmp/flow_logging.yml"
expect fail flow_logging_not_block "$tmp/flow_logging.yml"

if [ "$rc" = 0 ]; then
  echo "compose_prod_test: OK"
fi
exit "$rc"
