#!/usr/bin/env bash
# Thử Cloudflare Tunnel của CA dev: kiểm tra token, chạy cloudflared tạm, đối chiếu hostname công khai
# và gọi GET /healthz qua HTTPS. Không in token. Dùng: make test-tunnel   (hoặc bash deploy/test-tunnel.sh [--keep])
#
# Yêu cầu: `make up` đã chạy (CA nghe ở 127.0.0.1:8443, network docker `sshtrust_default`),
# .env có CLOUDFLARE_TUNNEL_TOKEN; Public Hostname trên Cloudflare trỏ tới http://ca:8443.
set -u
set +x

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${CLOUDFLARED_IMAGE:-cloudflare/cloudflared:2025.11.1}"
NET="${COMPOSE_NETWORK:-sshtrust_default}"
NAME="sshtrust-tunnel-test"
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1
# Body của /healthz: file tạm riêng (mktemp, quyền 600), xóa khi thoát; không dùng /tmp/<tên>.$$ (dễ bị symlink/đoán tên).
BODY="$(mktemp "${TMPDIR:-/tmp}/tt-body.XXXXXX")" || exit 1

ok()   { printf '  \033[32m✔\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31m✘\033[0m %s\n' "$*"; }
info() { printf '%s\n' "$*"; }
die()  { bad "$*"; exit 1; }

cleanup() { rm -f "$BODY"; [ "$KEEP" = 1 ] || docker rm -f "$NAME" >/dev/null 2>&1; }
trap cleanup EXIT

# Lọc mọi dòng có dạng token trước khi in log ra màn hình.
safe() { grep -v 'eyJ' | cut -c1-400; }

info "1) Đọc .env"
[ -f "$ROOT/.env" ] || die "Không có $ROOT/.env (sao chép từ .env.example)."
set -a; . "$ROOT/.env"; set +a
[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ] || die "CLOUDFLARE_TUNNEL_TOKEN trống trong .env."
ok "có CLOUDFLARE_TUNNEL_TOKEN (không in ra)"

info "2) Kiểm tra định dạng token"
# Token hợp lệ = base64 của JSON {"a":<account>,"t":<tunnel id>,"s":<secret>}.
fmt=$(printf '%s' "$CLOUDFLARE_TUNNEL_TOKEN" | python3 -I -c '
import sys, base64, json, re
raw = sys.stdin.read()
if raw != raw.strip() or re.search(r"\s", raw):
    print("BAD:token có khoảng trắng hoặc xuống dòng"); sys.exit()
if raw[:1] in "\"\x27":
    print("BAD:token bị bọc trong dấu nháy"); sys.exit()
if " " in raw or raw.lower().startswith("cloudflared"):
    print("BAD:đây là lệnh, không phải token (chỉ dán chuỗi token)"); sys.exit()
try:
    b = raw + "=" * (-len(raw) % 4)
    d = json.loads(base64.b64decode(b.replace("-", "+").replace("_", "/")))
except Exception as e:
    n = len(raw)
    odd = sorted({c for c in raw if not (c.isascii() and (c.isalnum() or c in "+/=-_"))})
    hint = []
    if n < 100: hint.append("token ngắn bất thường (token thật thường > 150 ký tự: có thể bị cắt)")
    if odd: hint.append("có ký tự ngoài bảng base64: " + " ".join(f"U+{ord(c):04X}" for c in odd[:6]))
    if raw.count("=") and not raw.endswith("="*raw.count("=")): hint.append("dấu = nằm giữa chuỗi")
    print("BAD:không giải mã được base64/JSON (độ dài " + str(n) + "; " + (", ".join(hint) or "không rõ nguyên nhân: kiểm tra có đúng là token chứ không phải Tunnel ID/API token") + ")"); sys.exit()
miss = [k for k in ("a", "t", "s") if k not in d]
if miss:
    print("BAD:thiếu trường " + ",".join(miss) + " (token tunnel phải có a, t, s)"); sys.exit()
print("OK:tunnel id " + str(d["t"]))
' 2>&1)
case "$fmt" in
  OK:*)  ok "định dạng hợp lệ (${fmt#OK:})" ;;
  BAD:*) die "token sai định dạng: ${fmt#BAD:}" ;;
  *)     die "không kiểm tra được token: $fmt" ;;
esac

info "3) CA cục bộ"
command -v docker >/dev/null || die "Không có docker."
if [ "$(curl -s --max-time 5 http://127.0.0.1:8443/healthz)" = "ok" ]; then
  ok "CA trả ok ở http://127.0.0.1:8443/healthz"
else
  die "CA không trả ok ở 127.0.0.1:8443 — chạy \`make up\` trước."
fi
docker network inspect "$NET" >/dev/null 2>&1 || die "Không thấy network docker '$NET' (đặt COMPOSE_NETWORK nếu khác)."

info "4) Chạy cloudflared tạm ($IMAGE)"
# Dừng tunnel của compose (nếu có) để hai bản không tranh nhau.
docker stop sshtrust-cloudflared-1 >/dev/null 2>&1
docker rm -f "$NAME" >/dev/null 2>&1
# TUNNEL_TOKEN được truyền theo tên biến (không đưa giá trị lên dòng lệnh).
export TUNNEL_TOKEN="$CLOUDFLARE_TUNNEL_TOKEN"
docker run -d --name "$NAME" --network "$NET" -e TUNNEL_TOKEN "$IMAGE" tunnel --no-autoupdate run >/dev/null \
  || die "Không chạy được container cloudflared."
unset TUNNEL_TOKEN

registered=0
for _ in $(seq 1 30); do
  logs=$(docker logs "$NAME" 2>&1)
  if printf '%s' "$logs" | grep -q "Registered tunnel connection"; then registered=1; break; fi
  if printf '%s' "$logs" | grep -qi "not valid"; then
    bad "Cloudflare từ chối token (\"Provided Tunnel token is not valid\"):"
    printf '%s\n' "$logs" | safe | tail -5 | sed 's/^/      /'
    info "   Gợi ý: token đã bị thu hồi/xoay, hoặc tunnel bị xóa; lấy token mới ở Zero Trust → Networks → Tunnels."
    exit 1
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" != "true" ]; then break; fi
  sleep 2
done
if [ "$registered" != 1 ]; then
  bad "Tunnel chưa đăng ký kết nối sau ~60 giây. Log cuối:"
  docker logs "$NAME" 2>&1 | safe | tail -8 | sed 's/^/      /'
  exit 1
fi
ok "tunnel đã đăng ký kết nối với Cloudflare"

info "5) Hostname công khai"
# Cấu hình ingress (từ dashboard) được cloudflared ghi vào log, kèm hostname.
hosts=""
for _ in $(seq 1 10); do
  hosts=$(docker logs "$NAME" 2>&1 | grep -oE '(\\?"hostname\\?":\\?")[^"\\]+' | sed -E 's/.*"//' | sort -u)
  [ -n "$hosts" ] && break
  sleep 2
done
if [ -z "$hosts" ]; then
  # Không có ingress từ Cloudflare: dùng CA_PUBLIC_URL nếu là https (hostname người dùng tự khai).
  case "${CA_PUBLIC_URL:-}" in
    https://*) hosts=$(printf '%s' "$CA_PUBLIC_URL" | sed -E 's#^https://([^/:]+).*#\1#')
               info "      (log không có cấu hình ingress; thử hostname từ CA_PUBLIC_URL)" ;;
    *) bad "Tunnel đã kết nối nhưng Cloudflare KHÔNG gửi cấu hình ingress: tunnel này chưa có Public Hostname."
       info "      Thêm ở Zero Trust → Networks → Tunnels → tunnel → Public Hostname:"
       info "      hostname <tên>.<domain>, Service = HTTP, URL = ca:8443; rồi đặt CA_PUBLIC_URL=https://<tên>.<domain> và chạy lại."
       exit 1 ;;
  esac
fi
printf '%s\n' "$hosts" | sed 's/^/      /'
# Service mà Public Hostname đang trỏ tới (từ ingress); phải là http://ca:8443 trong mạng compose.
svc=$(docker logs "$NAME" 2>&1 | grep -oE '(\\?"service\\?":\\?")[^"\\]+' | sed -E 's/.*"//' | grep -v '^http_status' | sort -u | head -3)
for s in $svc; do
  if [ "$s" = "http://ca:8443" ]; then ok "ingress service = $s"
  else
    bad "ingress service = $s (phải là http://ca:8443)"
    info "      Trong container cloudflared, 'localhost' không phải CA, và CA chạy HTTP (không phải HTTPS)."
    info "      Sửa ở Public Hostname: Service type = HTTP, URL = ca:8443."
    fail_ingress=1
  fi
done

info "6) Gọi CA qua HTTPS công khai"
fail=0; good=""
for h in $hosts; do
  case "$h" in \**) continue ;; esac   # bỏ qua wildcard
  code=$(curl -s -o "$BODY" -w '%{http_code}' --max-time 15 "https://$h/healthz")
  body=$(cat "$BODY" 2>/dev/null)
  if [ "$code" = "200" ] && [ "$body" = "ok" ]; then ok "https://$h/healthz → 200 ok"; good="$h"
  else bad "https://$h/healthz → HTTP $code (${body:0:60})"; fail=1; fi
done
[ -n "$good" ] || exit 1

info "7) Đối chiếu .env"
want="https://$good"
if [ "${CA_PUBLIC_URL:-}" = "$want" ]; then
  ok "CA_PUBLIC_URL khớp ($want)"
else
  bad "CA_PUBLIC_URL hiện là '${CA_PUBLIC_URL:-}' — nên đặt: CA_PUBLIC_URL=$want"
  fail=1
fi
[ "$KEEP" = 1 ] && info "Giữ container $NAME chạy (--keep). Dừng: docker rm -f $NAME"
[ "$fail" = 0 ] && info "KẾT QUẢ: tunnel hoạt động." || info "KẾT QUẢ: tunnel chạy nhưng cần sửa các mục ✘ ở trên."
exit "$fail"
