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

# ca_trusted_proxy_ok FILE IP: FILE (ca.yaml) có "trusted_proxies" là khóa CON TRỰC TIẾP của khối top-level "http:" (mức
# thụt lề của dòng con đầu tiên trong http) và chứa "IP/32" hoặc "IP". Hỗ trợ: http: { trusted_proxies: ["IP/32"] } (khóa
# cấp 1 của flow map), trusted_proxies: ["IP/32"] một dòng, và block "- IP/32" (cùng mức khóa hoặc thụt hơn).
# BỎ QUA: khóa lồng sâu (http > forwarded > trusted_proxies), chuỗi có chứa "trusted_proxies:", nội dung block scalar
# (| hoặc >) và mục của khóa lạ; khóa ở cột 0 ngoài http; khóa gõ sai (htpp:); comment (#...).
# Chỉ đọc document đầu: gặp "..." hoặc "---" thứ hai thì dừng (document sau không tính). Thiếu, rỗng ([]), IP khác
# hoặc không đọc được đều trả 1 (từ chối).
# GIỚI HẠN: đây KHÔNG phải parser YAML. Flow nhiều dòng ("[" mở rồi "]" ở dòng sau) bị từ chối (fail closed). IP so khớp
# đúng token (IP hoặc IP/32, nháy đơn/kép và [ ] { } , được bỏ). Chương trình awk chỉ dùng POSIX (BSD awk trên macOS,
# mawk/gawk trên Ubuntu).
ca_trusted_proxy_ok() {
  case "$2" in
    ""|*[!0-9.]*) return 1 ;;
  esac
  if awk -v ip="$2" '
    BEGIN { q = sprintf("%c", 39); found = 0; stop = 0; marker = 0; content = 0; inhttp = 0; inlist = 0; inscalar = 0; childInd = -1 }
    # indent_of: số ký tự thụt lề đầu dòng.
    function indent_of(s) { match(s, /^[ \t]*/); return RLENGTH }
    # has_ip: có token nào đúng IP hoặc IP/32 sau khi bỏ [ ] { } , " và nháy đơn (dạng flow).
    function has_ip(s,   n, a, i) {
      gsub(/[][{},"]/, " ", s)
      gsub("[" q "]", " ", s)
      n = split(s, a, /[ \t]+/)
      for (i = 1; i <= n; i++) {
        if (a[i] == ip || a[i] == ip "/32") return 1
      }
      return 0
    }
    # item_ip: mục block "- IP" (bỏ "-", nháy và khoảng trắng cuối); phải là đúng IP.
    function item_ip(s) {
      sub(/^[ \t]*-[ \t]*/, "", s)
      gsub("[\"" q "]", "", s)
      sub(/[ \t]+$/, "", s)
      return (s == ip || s == ip "/32")
    }
    # flow_http: dòng "http: { ... }". trusted_proxies phải là khóa cấp 1 của flow map: trước nó chỉ có khoảng trắng
    # hoặc "...," (không có ngoặc, nháy, nên không nằm trong chuỗi hay map con).
    function flow_http(v,   k, pre, val, e) {
      k = index(v, "trusted_proxies:")
      if (k == 0) return
      pre = substr(v, 2, k - 2)
      if (pre ~ /[][{}"]/ || index(pre, q) > 0) return
      if (pre !~ /^[ \t]*$/ && pre !~ /,[ \t]*$/) return
      val = substr(v, k + length("trusted_proxies:"))
      sub(/^[ \t]*/, "", val)
      if (substr(val, 1, 1) != "[") return
      e = index(val, "]")
      if (e > 0 && has_ip(substr(val, 1, e))) found = 1
    }
    {
      line = $0
      sub(/^[ \t]*#.*$/, "", line)
      sub(/[ \t]+#.*$/, "", line)
    }
    stop { next }
    line ~ /^[ \t]*$/ { next }
    line ~ /^\.\.\.[ \t]*$/ { stop = 1; next }
    line ~ /^---[ \t]*$/ { if (marker || content) stop = 1; marker = 1; next }
    { content = 1 }
    line ~ /^[^ \t]/ {
      inlist = 0; inscalar = 0; childInd = -1
      inhttp = (line ~ /^http:/)
      if (inhttp) {
        v = line; sub(/^http:[ \t]*/, "", v)
        if (substr(v, 1, 1) == "{") flow_http(v)
      }
      next
    }
    !inhttp { next }
    { ind = indent_of(line); body = substr(line, ind + 1) }
    # nội dung block scalar thụt sâu hơn khóa của nó: bỏ qua, kết thúc khi gặp dòng cùng mức hoặc nông hơn.
    inscalar && ind > sind { next }
    { inscalar = 0 }
    childInd < 0 { childInd = ind }
    ind < childInd { inlist = 0; next }
    inlist && body ~ /^-/ { if (item_ip(body)) found = 1; next }
    ind > childInd { next }
    { inlist = 0 }
    body ~ /^trusted_proxies:/ {
      v = body; sub(/^trusted_proxies:/, "", v); sub(/^[ \t]+/, "", v)
      if (v == "") inlist = 1
      else if (substr(v, 1, 1) == "[") { e = index(v, "]"); if (e > 0 && has_ip(substr(v, 1, e))) found = 1 }
      next
    }
    body ~ /^[^ \t:]+:[ \t]*[|>]/ { inscalar = 1; sind = ind }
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

# kc_public_ok PUBLIC_URL ADMIN_PASSWORD (R5-03): Keycloak DEV (deploy/docker-compose.keycloak.yml) được phép chạy với
# admin mặc định (admin/admin) CHỈ khi URL công khai là localhost/127.0.0.1 (cổng publish loopback). URL rỗng = mặc định
# localhost. Với URL khác (đặt sau tunnel https để phơi ra ngoài) thì ADMIN_PASSWORD phải đặt và khác "admin"; trả 1 nếu không.
# Không kiểm mật khẩu đủ mạnh (chỉ chặn mặc định); user mẫu trong realm vẫn cần xử lý tay khi phơi ra ngoài.
kc_public_ok() {
  case "$1" in
    ""|http://localhost|http://127.0.0.1|https://localhost|https://127.0.0.1) return 0 ;;
    http://localhost:*|http://127.0.0.1:*|https://localhost:*|https://127.0.0.1:*)
      _envcheck_kcp="${1##*:}"
      case "$_envcheck_kcp" in
        ""|*[!0-9]*) ;;
        *) return 0 ;;
      esac
      ;;
  esac
  case "$2" in
    ""|admin) return 1 ;;
  esac
  return 0
}
