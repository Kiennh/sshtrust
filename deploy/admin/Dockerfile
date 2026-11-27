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

FROM nginxinc/nginx-unprivileged:1.27-alpine
# SPA: mọi đường dẫn không phải file rơi về index.html. index.html không được cache (để đổi bản
# build có hiệu lực ngay); /assets/ có hash trong tên nên cache dài. add_header trong location
# KHÔNG kế thừa từ server, nên header cơ bản lặp lại ở từng location.
COPY <<'EOF' /etc/nginx/conf.d/default.conf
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
    }

    location / {
        try_files $uri /index.html;
        add_header Cache-Control "no-store" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Referrer-Policy "no-referrer" always;
    }
}
EOF
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
