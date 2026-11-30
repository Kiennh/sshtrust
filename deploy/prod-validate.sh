# prod-validate.sh — kiểm .env prod và deploy/prod/ca.yaml trước `make prod-check` / `make prod-up` (R3-02, R3-05).
# Dùng (POSIX sh): `set -- <đường-dẫn-.env> <ca.yaml>; . deploy/prod-validate.sh`. POSIX không cho `.` nhận tham số
# (dash bỏ qua, bash thì nhận): nên tham số phải đặt bằng `set --` TRƯỚC khi nguồn (R4-01). Thiếu tham số thứ hai
# thì mặc định deploy/prod/ca.yaml. PHẢI được NGUỒN từ recipe Makefile, trong
# CÙNG shell với `docker compose up`: sau khi nguồn, biến trong .env đã được export (set -a) và SSHTRUST_SITE,
# SSHTRUST_HTTP_BIND đã kiểm được đặt lại, nên compose (ưu tiên biến môi trường của shell hơn --env-file) dùng đúng
# giá trị đã kiểm, kể cả khi shell đã export giá trị khác từ trước.
# Lỗi: in thông điệp ra stderr rồi `exit 1` (thoát shell của recipe, recipe chạy với set -e). Cảnh báo: stderr, không dừng.
# Không dùng `local`: biến tạm có tiền tố _pv_. Hàm kiểm nằm trong deploy/envcheck.sh.

_pv_env="${1:-}"
_pv_ca="${2:-deploy/prod/ca.yaml}"

if [ -z "$_pv_env" ] || [ ! -f "$_pv_env" ]; then
  echo "Thiếu $_pv_env: cp deploy/prod/.env.example $_pv_env rồi điền giá trị." >&2
  exit 1
fi
if [ ! -f "$_pv_ca" ]; then
  echo "Thiếu $_pv_ca: cp configs/ca.prod.example.yaml $_pv_ca rồi sửa (xem deploy/README-prod.md mục 6)." >&2
  exit 1
fi

set -a
. "$_pv_env"
set +a
LC_ALL=C
export LC_ALL
. deploy/envcheck.sh

: "${SSHTRUST_REGISTRY:?Thiếu SSHTRUST_REGISTRY trong $_pv_env}" "${POSTGRES_PASSWORD:?Thiếu POSTGRES_PASSWORD trong $_pv_env}"
# R6-04 (CA reviewer): mật khẩu được ghép thẳng vào DSN postgres://...@postgres:5432 của service ca: chỉ A-Za-z0-9, >= 16 ký tự.
if ! pg_password_ok "$POSTGRES_PASSWORD"; then
  echo "POSTGRES_PASSWORD trong $_pv_env phải có >= 16 ký tự, chỉ gồm chữ và số (A-Za-z0-9): nó được ghép vào DSN của CA. Tạo: openssl rand -hex 24." >&2
  exit 1
fi

_pv_site="${SSHTRUST_SITE:-}"
if ! site_ok "$_pv_site"; then
  echo "SSHTRUST_SITE phải là hostname công khai (vd trust.example.com) hoặc :80 (sau tunnel/LB); hiện: '$_pv_site'." >&2
  exit 1
fi
_pv_bind="${SSHTRUST_HTTP_BIND:-127.0.0.1}"
if ! http_bind_ok "$_pv_site" "$_pv_bind"; then
  echo "SSHTRUST_HTTP_BIND=$_pv_bind không được phép: với SSHTRUST_SITE=:80 (HTTP thuần) chỉ dùng 127.0.0.1; hostname thì dùng IPv4 (vd 0.0.0.0)." >&2
  exit 1
fi
case "$_pv_site" in
  :80) ;;
  *)
    case "$_pv_bind" in
      127.0.0.1|localhost) echo "CẢNH BÁO: SSHTRUST_SITE=$_pv_site là hostname nhưng bind loopback: Caddy không nhận được kết nối từ Internet để cấp TLS (chỉ ổn khi có reverse proxy trên host). Xem deploy/README-prod.md mục 7." >&2 ;;
    esac
    ;;
esac

# Ghim giá trị đã kiểm vào shell: compose trong cùng shell sẽ thấy đúng các giá trị này.
SSHTRUST_SITE="$_pv_site"
SSHTRUST_HTTP_BIND="$_pv_bind"
export SSHTRUST_SITE SSHTRUST_HTTP_BIND

# ca.yaml: IP cố định của Caddy đọc từ docker-compose.prod.yml (service caddy, mạng proxy), không hardcode.
_pv_caddy_ip="$(awk '/^  caddy:/ { c = 1; next } /^[^ #]/ { c = 0 } /^  [A-Za-z]/ { c = 0 } c && /ipv4_address:/ { print $NF; exit }' deploy/docker-compose.prod.yml)"
case "$_pv_caddy_ip" in
  ""|*[!0-9.]*)
    echo "Không đọc được IP cố định của Caddy (ipv4_address của service caddy) trong deploy/docker-compose.prod.yml." >&2
    exit 1
    ;;
esac
if ! ca_trusted_proxy_ok "$_pv_ca" "$_pv_caddy_ip"; then
  echo "$_pv_ca: http.trusted_proxies phải chứa \"$_pv_caddy_ip/32\" (IP cố định của Caddy trong docker-compose.prod.yml). Thiếu hoặc rỗng thì CA không đọc X-Forwarded-For: rate limit thành một ngân sách chung và audit chỉ ghi IP của Caddy. Xem deploy/README-prod.md mục 6." >&2
  exit 1
fi
# node_dist_dir: image CA đóng gói sshtrust-node + SHA256SUMS tại /opt/sshtrust/dist (Dockerfile); compose prod không còn
# mount thư mục host vào /dist. ca.yaml cũ còn "node_dist_dir: /dist" thì /dl/* trả 404 (CA chỉ ghi WARN): chặn ở đây.
_pv_dist="$(sed -n 's/^node_dist_dir:[[:space:]]*//p' "$_pv_ca" | sed 's/[[:space:]]*#.*$//' | tr -d "\"' \t" | head -n 1)"
_pv_public_on=0
if grep -q '^public_url:[[:space:]]*[^[:space:]#]' "$_pv_ca"; then _pv_public_on=1; fi
if [ -n "$_pv_dist" ] && [ "$_pv_dist" != /opt/sshtrust/dist ]; then
  echo "$_pv_ca: node_dist_dir phải là /opt/sshtrust/dist (thư mục node đóng gói trong image CA; hiện: '$_pv_dist'). Compose prod không còn mount /dist từ host: đặt đúng giá trị này, rồi make prod-up. Xem deploy/README-prod.md mục 8." >&2
  exit 1
fi
if [ -z "$_pv_dist" ] && [ "$_pv_public_on" = 1 ]; then
  echo "$_pv_ca: public_url đã bật nhưng thiếu node_dist_dir: /opt/sshtrust/dist (không có nó thì /dl/* trả 404 và install-node.sh không tải được binary). Xem deploy/README-prod.md mục 8." >&2
  exit 1
fi
if ! ca_cors_empty_ok "$_pv_ca"; then
  echo "CẢNH BÁO: $_pv_ca: cors_origins không rỗng. Mẫu prod để rỗng: admin portal và CA dùng chung một origin qua Caddy." >&2
fi
case "$_pv_site" in
  :80) ;;
  *)
    if ! ca_public_url_ok "$_pv_ca" "https://$_pv_site"; then
      echo "CẢNH BÁO: $_pv_ca: public_url phải là https://$_pv_site (thiếu hoặc khác SSHTRUST_SITE). Admin portal và CA dùng chung origin này." >&2
    fi
    ;;
esac
