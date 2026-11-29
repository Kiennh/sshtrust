# envcheck.sh — kiểm tra giá trị .env trước khi `make real-config` đưa chúng vào deploy/.generated/ca.yaml.
# Dùng: `. deploy/envcheck.sh` (POSIX sh, chạy được dưới dash và bash). Gọi sau khi đã đặt LC_ALL=C.
#
# Nguyên tắc: allowlist trên TOÀN BỘ chuỗi bằng `case`, KHÔNG dùng grep: grep khớp theo từng dòng nên giá trị
# có xuống dòng (vd "ok<LF>  admin_portal_client: x") vẫn qua. Mọi ký tự ngoài tập cho phép (xuống dòng, khoảng
# trắng, nháy, |, &, \, backtick, $, #, ...) đều bị từ chối. Hàm trả 0 nếu hợp lệ, khác 0 nếu không.
# Không dùng `local` (không có trong POSIX sh): biến tạm có tiền tố _.

# ident_ok GIÁ_TRỊ MAX [alnum]: client ID, chỉ gồm chữ, số, '.', '_', '-'; độ dài 1..MAX.
# Tham số thứ 3 "alnum": ký tự đầu phải là chữ hoặc số.
ident_ok() {
  case "$1" in
    ""|*[!A-Za-z0-9._-]*) return 1 ;;
  esac
  [ "${#1}" -le "$2" ] || return 1
  if [ "${3:-}" = alnum ]; then
    case "$1" in
      [A-Za-z0-9]*) ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

# path_ok GIÁ_TRỊ MAX: audience, admin_group, group_prefix; gồm A-Za-z0-9 . _ ~ % : / -, độ dài 1..MAX.
path_ok() {
  case "$1" in
    ""|*[!A-Za-z0-9._~%:/-]*) return 1 ;;
  esac
  [ "${#1}" -le "$2" ]
}

# issuer_ok GIÁ_TRỊ: KEYCLOAK_ISSUER phải là https://... và đúng tập ký tự của path_ok (tối đa 512).
issuer_ok() {
  case "$1" in
    https://?*) path_ok "$1" 512 ;;
    *) return 1 ;;
  esac
}

# origin_ok GIÁ_TRỊ: origin scheme://host[:port] (http hoặc https), không đường dẫn, không '/' cuối,
# host gồm A-Za-z0-9 . -, port 1..5 chữ số. Dùng cho ADMIN_PUBLIC_URL và CA_PUBLIC_URL.
origin_ok() {
  case "$1" in
    *[!A-Za-z0-9.:/-]*) return 1 ;;
    https://*) _envcheck_rest="${1#https://}" ;;
    http://*) _envcheck_rest="${1#http://}" ;;
    *) return 1 ;;
  esac
  case "$_envcheck_rest" in
    ""|*/*) return 1 ;;
  esac
  _envcheck_host="${_envcheck_rest%%:*}"
  case "$_envcheck_host" in
    ""|*[!A-Za-z0-9.-]*) return 1 ;;
  esac
  case "$_envcheck_rest" in
    *:*)
      _envcheck_port="${_envcheck_rest#*:}"
      case "$_envcheck_port" in
        ""|*[!0-9]*) return 1 ;;
      esac
      [ "${#_envcheck_port}" -le 5 ] || return 1
      ;;
  esac
  return 0
}

# prod_issuer_ok GIÁ_TRỊ: như issuer_ok nhưng KHÔNG có '/' cuối (CSP ghép '/' vào issuer; '//' làm hỏng CSP).
prod_issuer_ok() {
  issuer_ok "$1" || return 1
  case "$1" in
    */) return 1 ;;
  esac
  return 0
}

# site_ok GIÁ_TRỊ: SSHTRUST_SITE là ":80" (HTTP sau Cloudflare Tunnel/LB) hoặc hostname công khai (chữ, số, '.', '-').
site_ok() {
  case "$1" in
    :80) return 0 ;;
    ""|*[!A-Za-z0-9.-]*) return 1 ;;
  esac
  [ "${#1}" -le 253 ]
}

# http_bind_ok SITE BIND: SSHTRUST_HTTP_BIND (IP bind cổng publish của Caddy). Khi SITE là ":80" thì HTTP không có
# TLS, nên BIND phải là loopback: bind 0.0.0.0 phơi HTTP thuần ra mọi giao diện và đi vòng WAF/Access của tunnel
# (Docker publish cũng vòng qua ufw). Hostname (Caddy tự TLS) cho phép IPv4 bất kỳ. BIND rỗng = 127.0.0.1.
http_bind_ok() {
  case "$2" in
    ""|127.0.0.1|localhost) return 0 ;;
  esac
  case "$1" in
    :80) return 1 ;;
  esac
  case "$2" in
    *[!0-9.]*) return 1 ;;
  esac
  [ "${#2}" -le 15 ]
}

# duration_ok GIÁ_TRỊ: khoảng thời gian kiểu Go (5m, 90s, 1h30m, 5ms), đúng dạng ([0-9]+(ms|s|m|h))+, tối đa 20 ký tự.
duration_ok() {
  case "$1" in
    ""|*[!0-9msh]*) return 1 ;;
  esac
  [ "${#1}" -le 20 ] || return 1
  _envcheck_r="$1"
  while [ -n "$_envcheck_r" ]; do
    _envcheck_n="${_envcheck_r%%[!0-9]*}"
    [ -n "$_envcheck_n" ] || return 1
    _envcheck_r="${_envcheck_r#"$_envcheck_n"}"
    [ -n "$_envcheck_r" ] || return 1
    case "$_envcheck_r" in
      ms*) _envcheck_r="${_envcheck_r#ms}" ;;
      [smh]*) _envcheck_r="${_envcheck_r#?}" ;;
      *) return 1 ;;
    esac
  done
  return 0
}

# ca_trusted_proxy_ok FILE IP: FILE (ca.yaml) có trusted_proxies NẰM TRONG khối top-level "http:" và chứa "IP/32" hoặc
# "IP". Hỗ trợ: dạng flow một dòng (http: { trusted_proxies: ["IP/32"] } hoặc trusted_proxies: ["IP/32"] dưới http:),
# dạng block nhiều dòng (trusted_proxies: rồi các dòng "- IP/32"). Bỏ qua comment (#...), khóa ở cột 0 ngoài http
# (vd trusted_proxies: ở cột 0), khóa gõ sai (htpp:). Thiếu, rỗng ([]) hoặc IP khác đều trả 1. IP chỉ gồm chữ số và '.'
# (lấy từ docker-compose.prod.yml).
# GIỚI HẠN: đây KHÔNG phải parser YAML. Không hỗ trợ flow nhiều dòng (danh sách "[" mở trên dòng này, "]" ở dòng sau:
# trả 1 = từ chối, an toàn), khóa lồng sâu hơn một mức trong http bị coi như trong http, và nháy đơn/không nháy đều
# được bỏ nháy để so. Chương trình awk chỉ dùng POSIX (chạy được BSD awk trên macOS và mawk/gawk trên Ubuntu).
ca_trusted_proxy_ok() {
  case "$2" in
    ""|*[!0-9.]*) return 1 ;;
  esac
  if awk -v ip="$2" '
    # has_ip: có token nào đúng IP hoặc IP/32 sau khi bỏ [ ] { } , " và nháy đơn.
    function has_ip(s,   q, n, a, i) {
      q = sprintf("%c", 39)
      gsub(/[][{},"]/, " ", s)
      gsub("[" q "]", " ", s)
      n = split(s, a, /[ \t]+/)
      for (i = 1; i <= n; i++) {
        if (a[i] == ip || a[i] == ip "/32") return 1
      }
      return 0
    }
    # key: tìm khóa trusted_proxies: trong s (dòng đã bỏ comment). Không có giá trị = danh sách block theo sau.
    function key(s,   v) {
      s = " " s
      if (match(s, /[ \t{,]trusted_proxies:/) == 0) return
      v = substr(s, RSTART + RLENGTH)
      sub(/^[ \t]+/, "", v)
      if (v == "") { inlist = 1; return }
      if (substr(v, 1, 1) != "[") return
      e = index(v, "]")
      if (e == 0) return
      if (has_ip(substr(v, 1, e))) found = 1
    }
    {
      line = $0
      sub(/^[ \t]*#.*$/, "", line)
      sub(/[ \t]+#.*$/, "", line)
    }
    line ~ /^[ \t]*$/ { next }
    line ~ /^[^ \t]/ {
      inlist = 0
      inhttp = (line ~ /^http:/)
      if (inhttp) key(line)
      next
    }
    !inhttp { next }
    inlist && line ~ /^[ \t]+-/ {
      item = line
      sub(/^[ \t]+-/, "", item)
      if (has_ip(item)) found = 1
      next
    }
    { inlist = 0; key(line) }
    END { exit !found }
  ' "$1"; then
    return 0
  fi
  return 1
}

# ca_cors_empty_ok FILE: cors_origins trong FILE rỗng: "[]" (hoặc không có giá trị) và không có mục danh sách "- ...".
# Trả 1 nếu có origin. Chỉ là cảnh báo ở prod-check: mẫu prod để rỗng vì admin và CA cùng origin qua Caddy.
ca_cors_empty_ok() {
  awk '
    /^cors_origins:/ {
      v = $0; sub(/^cors_origins:/, "", v); sub(/[ \t]*#.*$/, "", v); gsub(/[ \t]/, "", v)
      incors = 1
      if (v != "" && v != "[]") bad = 1
      next
    }
    incors && /^[ \t]+-/ { bad = 1; next }
    incors && /^[^ \t#]/ { incors = 0 }
    END { exit bad }' "$1"
}

# ca_public_url_ok FILE URL: public_url trong FILE bằng đúng URL (bỏ nháy và comment cuối dòng). Thiếu khóa = trả 1.
ca_public_url_ok() {
  _envcheck_pu="$(awk '/^public_url:/ { sub(/^public_url:[ \t]*/, ""); sub(/[ \t]*#.*$/, ""); gsub(/"/, ""); print; exit }' "$1")"
  [ "$_envcheck_pu" = "$2" ]
}
