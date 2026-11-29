#!/bin/sh
# compose_tmpfs_test.sh (R5-01): mọi service có `read_only: true` trong deploy/docker-compose.prod.yml phải có /tmp ghi được
# qua tmpfs (dạng tmpfs: hoặc volume type: tmpfs target: /tmp). Lý do: CA dựng KRL bằng ssh-keygen -k trong
# os.MkdirTemp("", ...) = /tmp; rootfs chỉ đọc không có /tmp ghi được thì EROFS, mọi GET /v1/krl trả 500, node giữ KRL cũ
# và thu hồi không có hiệu lực trên sshd. Chạy qua `make lint` (check-install); không cần Docker.
#
# Giới hạn của parser (awk POSIX, KHÔNG phải YAML đầy đủ):
#  - service là dòng thụt đúng 2 khoảng trắng trong khối `services:`; key thuộc service thụt đúng 4.
#  - read_only: true/yes/on (không phân biệt hoa thường). tmpfs: dạng flow [..], scalar, block list "- ...", nhiều dòng.
#  - volume tmpfs long syntax (type: tmpfs + target: /tmp, dạng khối hoặc { ... }) cũng được nhận. Một volumes flow
#    [...] trên một dòng được coi là MỘT item.
#  - comment: bỏ dòng bắt đầu bằng # và phần ` #...` sau khoảng trắng.
#  - KHÔNG hỗ trợ anchor/alias YAML, service khai báo dạng flow `ca: {...}`, chuỗi chứa ` #`, hay key lồng khác mức.
#    Gặp cú pháp ngoài các dạng này thì sửa parser, đừng nới test.
set -u
dir="$(cd "$(dirname "$0")" && pwd)" || exit 1
prod="$dir/docker-compose.prod.yml"
tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Chương trình awk: in "tên ro tmp" cho mỗi service (ro, tmp là 0/1).
prog=$(cat <<'EOF'
function indent(s) { match(s, /^ */); return RLENGTH }
function unq(s) { gsub(/["']/, "", s); sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
# item volume có type: tmpfs và target: /tmp (khối hoặc { ... }).
function item_tmp(s) {
  gsub(/["']/, "", s)
  return (s ~ /type:[ \t]*tmpfs([ \t,}]|$)/ && s ~ /target:[ \t]*\/tmp\/?([ \t,}]|$)/)
}
# giá trị tmpfs: có token /tmp (bỏ option sau ':'); "-" của block list bị bỏ qua.
function tmpfs_tmp(s,   n, a, i, t) {
  gsub(/["']/, "", s)
  gsub(/[][,{}]/, " ", s)
  n = split(s, a, /[ \t]+/)
  for (i = 1; i <= n; i++) {
    t = a[i]
    if (t == "-" || t == "") continue
    sub(/:.*$/, "", t)
    if (t == "/tmp" || t == "/tmp/") return 1
  }
  return 0
}
function vflush() { if (item_tmp(vcur)) tmpvol = 1; vcur = "" }
function flush() {
  if (svc == "") return
  vflush()
  printf "%s %d %d\n", svc, ro, (tmpfs_tmp(tmptext) || tmpvol)
  svc = ""
}
BEGIN { insvc = 0; svc = ""; ro = 0; tmpvol = 0; tmptext = ""; vcur = ""; key = "" }
/^[ \t]*$/ || /^[ \t]*#/ { next }
{
  line = $0
  sub(/[ \t]+#.*$/, "", line)
  ind = indent(line)
  body = substr(line, ind + 1)
  if (ind == 0) { flush(); insvc = (body ~ /^services:[ \t]*$/); next }
  if (!insvc) next
  if (ind == 2) {
    flush()
    if (body ~ /^[A-Za-z0-9_.-]+:[ \t]*$/) {
      svc = body; sub(/:.*$/, "", svc)
      ro = 0; tmpvol = 0; tmptext = ""; vcur = ""; key = ""
    }
    next
  }
  if (svc == "" || ind < 4) next
  if (ind == 4) {
    vflush(); key = ""
    if (body ~ /^[A-Za-z_]+:/) {
      key = body; sub(/:.*$/, "", key)
      val = body; sub(/^[^:]*:/, "", val); val = unq(val)
      if (key == "read_only") ro = (tolower(val) ~ /^(true|yes|on)$/) ? 1 : 0
      if (key == "tmpfs") tmptext = val
      if (key == "volumes") vcur = val
    }
    next
  }
  if (key == "tmpfs") tmptext = tmptext " " body
  else if (key == "volumes") {
    if (body ~ /^-/) { vflush(); vcur = substr(body, 2) } else vcur = vcur " " body
  }
}
END { flush() }
EOF
)

rc=0
parse() { awk "$prog" "$1"; }
# violations FILE: tên các service read_only mà không có /tmp tmpfs.
violations() { parse "$1" | awk '$2 == 1 && $3 == 0 { print $1 }'; }

# expect pass|fail NAME FILE: parser phải thấy ít nhất một service; pass = không vi phạm, fail = phải có vi phạm.
expect() {
  want=$1; name=$2; file=$3
  if [ "$(parse "$file" | awk 'END { print NR }')" -eq 0 ]; then
    echo "compose_tmpfs_test: $name: parser không thấy service nào (cú pháp ngoài parser?)" >&2
    rc=1; return
  fi
  bad=$(violations "$file" | tr '\n' ' ')
  if [ "$want" = pass ] && [ -n "$bad" ]; then
    echo "compose_tmpfs_test: $name: read_only nhưng không có tmpfs /tmp: $bad" >&2; rc=1
  fi
  if [ "$want" = fail ] && [ -z "$bad" ]; then
    echo "compose_tmpfs_test: $name: cần phát hiện thiếu tmpfs /tmp nhưng không thấy" >&2; rc=1
  fi
}

# mk NAME: đọc thân các service từ stdin, ghi $tmp/NAME.yml (có khối services: và networks: như file thật).
mk() {
  { printf 'services:\n'; cat; printf 'networks:\n  proxy: {}\n'; } > "$tmp/$1.yml"
}

# 1) File thật: phải đạt, và ca phải được parse là read_only + tmpfs /tmp.
expect pass real "$prod"
parse "$prod" | awk '$1 == "ca" && $2 == 1 && $3 == 1 { ok = 1 } END { exit !ok }' ||
  { echo "compose_tmpfs_test: ca không được parse là read_only + tmpfs /tmp trong $prod" >&2; rc=1; }

# 2) Mutation: bỏ dòng tmpfs của ca trên bản sao của file thật, phải ĐỎ.
awk '$0 ~ /^  [A-Za-z0-9_.-]+:/ { s = $0 } !(s ~ /^  ca:/ && $0 ~ /^    tmpfs:/) { print }' "$prod" > "$tmp/mutant_ca.yml"
expect fail mutant_ca_no_tmpfs "$tmp/mutant_ca.yml"

# 3) Các cú pháp hợp lệ phải đạt.
mk ok_flow <<'EOF'
  ca:
    read_only: true
    tmpfs: ["/tmp:size=64m,mode=1777,noexec,nosuid"]
EOF
expect pass ok_flow "$tmp/ok_flow.yml"

mk ok_block <<'EOF'
  ca:
    read_only: true
    tmpfs:
      - /tmp:size=64m
EOF
expect pass ok_block "$tmp/ok_block.yml"

mk ok_multiline <<'EOF'
  ca:
    read_only: true
    tmpfs: [
      "/tmp:size=64m"
    ]
EOF
expect pass ok_multiline "$tmp/ok_multiline.yml"

mk ok_scalar <<'EOF'
  ca:
    read_only: true
    tmpfs: /tmp
EOF
expect pass ok_scalar "$tmp/ok_scalar.yml"

mk ok_quoted <<'EOF'
  ca:
    read_only: "true"
    tmpfs: ['/tmp']
EOF
expect pass ok_quoted "$tmp/ok_quoted.yml"

mk ok_inline_comment <<'EOF'
  ca:
    read_only: true  # rootfs chỉ đọc
    tmpfs: [/tmp]    # KRL
EOF
expect pass ok_inline_comment "$tmp/ok_inline_comment.yml"

mk ok_longvol <<'EOF'
  ca:
    read_only: true
    volumes:
      - ./a.yml:/etc/a.yml:ro
      - type: tmpfs
        target: /tmp
EOF
expect pass ok_longvol "$tmp/ok_longvol.yml"

mk ok_longvol_flow <<'EOF'
  ca:
    read_only: true
    volumes:
      - { type: tmpfs, target: /tmp }
EOF
expect pass ok_longvol_flow "$tmp/ok_longvol_flow.yml"

mk ok_not_ro <<'EOF'
  ca:
    read_only: false
  web:
    image: x
EOF
expect pass ok_not_ro "$tmp/ok_not_ro.yml"

# 4) Vi phạm phải bị bắt.
mk bad_none <<'EOF'
  ca:
    read_only: true
    cap_drop: [ALL]
EOF
expect fail bad_none "$tmp/bad_none.yml"

mk bad_yes <<'EOF'
  ca:
    read_only: yes
EOF
expect fail bad_yes "$tmp/bad_yes.yml"

mk bad_var_tmp <<'EOF'
  ca:
    read_only: true
    tmpfs: [/var/tmp]
EOF
expect fail bad_var_tmp "$tmp/bad_var_tmp.yml"

mk bad_prefix <<'EOF'
  ca:
    read_only: true
    tmpfs: ["/tmpx:size=1m"]
EOF
expect fail bad_prefix "$tmp/bad_prefix.yml"

mk bad_commented <<'EOF'
  ca:
    read_only: true
    # tmpfs: [/tmp]
EOF
expect fail bad_commented "$tmp/bad_commented.yml"

mk bad_bind_tmp <<'EOF'
  ca:
    read_only: true
    volumes:
      - ./scratch:/tmp
EOF
expect fail bad_bind_tmp "$tmp/bad_bind_tmp.yml"

mk bad_longvol_bind <<'EOF'
  ca:
    read_only: true
    volumes:
      - type: bind
        source: ./scratch
        target: /tmp
EOF
expect fail bad_longvol_bind "$tmp/bad_longvol_bind.yml"

# tmpfs của service khác không được tính cho ca.
mk bad_leak <<'EOF'
  ca:
    read_only: true
  admin:
    read_only: true
    tmpfs: [/tmp]
EOF
expect fail bad_leak "$tmp/bad_leak.yml"
[ "$(violations "$tmp/bad_leak.yml" | tr '\n' ' ')" = "ca " ] ||
  { echo "compose_tmpfs_test: bad_leak: chỉ ca phải bị bắt (tmpfs của admin không được tính cho ca)" >&2; rc=1; }

if [ "$rc" = 0 ]; then
  echo "compose_tmpfs_test: OK"
fi
exit "$rc"
