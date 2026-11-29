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

# ca_trusted_proxy_ok FILE IP: FILE (ca.yaml) có dòng trusted_proxies chứa "IP/32" hoặc "IP" (có nháy kép), không tính
# comment cuối dòng. Thiếu khóa, rỗng ([]) hoặc IP khác đều trả 1. IP chỉ gồm chữ số và '.' (lấy từ docker-compose.prod.yml).
ca_trusted_proxy_ok() {
  case "$2" in
    ""|*[!0-9.]*) return 1 ;;
  esac
  _envcheck_tp="$(awk '/^[ \t]*trusted_proxies:/ { sub(/[ \t]*#.*$/, ""); print; exit }' "$1")"
  case "$_envcheck_tp" in
    *"\"$2/32\""*|*"\"$2\""*) return 0 ;;
  esac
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
