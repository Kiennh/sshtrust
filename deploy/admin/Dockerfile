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
RUN npm run build

# Cấu hình nginx: mẫu có __CSP__, được thế bằng CSP thật ở stage build (root, ghi được /out). Stage chạy
# không chạy sed trong image nginx-unprivileged vì user đó không ghi được /etc/nginx/conf.d.
# CSP (security review L3): cùng chính sách với deploy/prod/Caddyfile. connect-src chỉ tới issuer (dấu '/'
# cuối = mọi đường dẫn dưới realm) và CA (VITE_CA_URL nếu khác origin; trống = cùng origin). img-src data:
# vì CSS của Tabler dùng url("data:image/svg+xml,...") (kiểm trong dist/assets/*.css).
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
# Từ chối build nếu thiếu issuer (CSP thiếu connect-src sẽ chặn đăng nhập mà không báo lỗi rõ ràng).
# Giá trị đã được deploy/envcheck.sh kiểm ký tự ở make real-config (ADMIN_CA_URL không chứa & | \ ").
RUN set -e; [ -n "$VITE_OIDC_ISSUER" ] || { echo "Thiếu build arg VITE_OIDC_ISSUER (CSP cần issuer)" >&2; exit 1; }; \
    csp="default-src 'self'; connect-src 'self' ${VITE_OIDC_ISSUER}/ ${VITE_CA_URL}; frame-src ${VITE_OIDC_ISSUER}/; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"; \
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
