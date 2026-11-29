# syntax=docker/dockerfile:1
# Admin portal (web/admin): build tĩnh bằng Vite rồi phục vụ bằng nginx không đặc quyền.
# Build context là web/admin (xem deploy/docker-compose.yml). Mọi ARG VITE_* bị NHÚNG vào bundle
# phía trình duyệt: chỉ giá trị công khai (client OIDC là public, không có secret).
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG VITE_CA_URL
ARG VITE_OIDC_ISSUER
ARG VITE_OIDC_CLIENT_ID
ARG VITE_OIDC_ELEVATED_CLIENT_ID
ARG VITE_ADMIN_GROUP
ENV VITE_CA_URL=$VITE_CA_URL \
    VITE_OIDC_ISSUER=$VITE_OIDC_ISSUER \
    VITE_OIDC_CLIENT_ID=$VITE_OIDC_CLIENT_ID \
    VITE_OIDC_ELEVATED_CLIENT_ID=$VITE_OIDC_ELEVATED_CLIENT_ID \
    VITE_ADMIN_GROUP=$VITE_ADMIN_GROUP
# Issuer được chuẩn hóa MỘT lần ở đây: bỏ '/' cuối. Bundle và CSP (stage dưới) cùng dùng giá trị này,
# nên không thể lệch nhau. Thiếu issuer thì build từ chối (không có CSP connect-src, đăng nhập lỗi không báo rõ).
RUN set -e; \
    [ -n "$VITE_OIDC_ISSUER" ] || { echo "Thiếu build arg VITE_OIDC_ISSUER (bundle và CSP cần issuer)" >&2; exit 1; }; \
    export VITE_OIDC_ISSUER="${VITE_OIDC_ISSUER%/}"; \
    npm run build

# Cấu hình nginx: mẫu có __CSP__, được thế bằng CSP thật ở stage build (root, ghi được /out). Stage chạy
# không chạy sed trong image nginx-unprivileged vì user đó không ghi được /etc/nginx/conf.d.
# CSP (security review L3) là NƠI PHÁT CSP DUY NHẤT của admin portal, cả dev lẫn prod (Caddy prod không đặt CSP,
# chỉ chuyển tiếp header này). Các nguồn:
#   - connect-src: issuer (dấu '/' cuối = mọi đường dẫn dưới realm) và CA (VITE_CA_URL nếu khác origin; trống = 'self');
#   - frame-src: chỉ issuer ('/' cuối). Portal KHÔNG được nhúng iframe từ chính nó: không có 'self'. Lý do: trang
#     /auth/callback (silent_redirect_uri = redirect_uri) có X-Frame-Options DENY và frame-ancestors 'none' (location /
#     bên dưới), nên trình duyệt không hiển thị nó trong iframe; thêm 'self' không làm silent renew chạy được. Iframe của
#     issuer (monitorSession: login-status-iframe.html) vẫn cần ${iss}/. Popup nâng quyền là cửa sổ top-level (không
#     phải iframe). Ghi chú cho web/admin: automaticSilentRenew không bật useRefreshToken nên gia hạn vẫn dựa iframe và
#     hỏng từ trước; khi sửa (useRefreshToken: true, không cần iframe) thì frame-src không đổi;
#   - form-action 'self': portal không submit form ra ngoài (đăng nhập là chuyển hướng top-level);
#   - img-src data: vì CSS của Tabler dùng url("data:image/svg+xml,...") (kiểm trong dist/assets/*.css).
COPY <<'EOF' /out/default.conf.tmpl
server {
    listen 8080;
    server_name _;
    server_tokens off;
    root /usr/share/nginx/html;
    index index.html;

    location /assets/ {
        try_files $uri =404;
        add_header Cache-Control "public, max-age=31536000, immutable" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Content-Security-Policy "__CSP__" always;
    }

    location / {
        try_files $uri /index.html;
        add_header Cache-Control "no-store" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Referrer-Policy "no-referrer" always;
        add_header Content-Security-Policy "__CSP__" always;
    }
}
EOF
# Ký tự của issuer và CA được kiểm trước khi đưa vào CSP (CSP không được chứa khoảng trắng, nháy, ';').
# Giá trị đã được deploy/envcheck.sh kiểm ở make prod-check / real-config; đây là lưới cuối ở image.
RUN set -e; \
    iss="${VITE_OIDC_ISSUER%/}"; ca="${VITE_CA_URL:-}"; \
    case "$iss" in https://*|http://*) ;; *) echo "VITE_OIDC_ISSUER phải bắt đầu bằng https:// (http:// chỉ cho dev)" >&2; exit 1 ;; esac; \
    case "$iss$ca" in *[!A-Za-z0-9._~%:/-]*) echo "VITE_OIDC_ISSUER/VITE_CA_URL chứa ký tự ngoài A-Za-z0-9._~%:/- (không đưa được vào CSP)" >&2; exit 1 ;; esac; \
    csp="default-src 'self'; connect-src 'self' ${iss}/ ${ca}; frame-src ${iss}/; form-action 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"; \
    sed "s|__CSP__|${csp}|g" /out/default.conf.tmpl > /out/default.conf; \
    if grep -q '__CSP__' /out/default.conf; then echo "Không thế được __CSP__" >&2; exit 1; fi

FROM nginxinc/nginx-unprivileged:1.27-alpine
# SPA: mọi đường dẫn không phải file rơi về index.html. index.html không được cache (để đổi bản
# build có hiệu lực ngay); /assets/ có hash trong tên nên cache dài. add_header trong location
# KHÔNG kế thừa từ server, nên header cơ bản lặp lại ở từng location.
# HSTS không đặt ở đây: nginx chỉ nói HTTP với Caddy trong mạng compose; Caddy (prod) gửi HSTS cho trình duyệt.
COPY --from=build /out/default.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
