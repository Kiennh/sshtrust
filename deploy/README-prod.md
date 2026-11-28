# Production: ghi chú vận hành và việc còn dở (hạ tầng)

Tài liệu này bổ sung cho `deploy/vault/README.md` (Vault, token CA), `deploy/README-node.md` (node, Keycloak Admin API)
và `deploy/README-tunnel.md`. Các mục dưới là kết quả rà soát bảo mật hạ tầng.

## 1. Build image: secret không vào build context

- `.dockerignore` ở gốc repo loại `.env*`, `deploy/prod`, `deploy/dev-secrets`, `deploy/.generated`, `.git`, `bin`, `web`,
  `apple`, `mobile`, `gateway`, `docs`, `**/*.pem|key|p12|pfx`. Đây là lưới an toàn thứ hai.
- `Dockerfile` (CA) và `deploy/sshd/Dockerfile` chỉ `COPY` đường dẫn Go cần thiết (allowlist), không `COPY . .`.
  Image CA cần `deploy/embed.go` và `deploy/install-node.sh` (package `deploy` nhúng script cài đặt).
- Khi thêm package Go mới đọc file từ repo lúc build, thêm đường dẫn đó vào allowlist. Build sẽ lỗi rõ ràng nếu quên.
- `deploy/admin/Dockerfile` dùng `deploy/admin/Dockerfile.dockerignore` (`.env*`, `node_modules`, `dist`).

## 2. CSP và HSTS cho admin portal (L3)

- Prod (`deploy/prod/Caddyfile`): CSP chỉ áp cho nhánh SPA (`handle` admin), không áp cho CA. `connect-src` và `frame-src` tới
  `KEYCLOAK_ISSUER` (có `/` cuối để khớp mọi đường dẫn dưới realm). `KEYCLOAK_ISSUER` được truyền vào service `caddy` trong
  `docker-compose.prod.yml` (bắt buộc). HSTS `max-age=31536000` ở mức site, không có `includeSubDomains`/`preload`.
- Nginx (`deploy/admin/Dockerfile`): cùng CSP, thế `VITE_OIDC_ISSUER` và `VITE_CA_URL` lúc build (build từ chối nếu thiếu issuer).
- `img-src data:` là phần thêm vào so với mẫu ban đầu: CSS của Tabler dùng `url("data:image/svg+xml,...")`.
- Chưa kiểm chứng trong trình duyệt. Kiểm tra sau khi triển khai: mở console, đăng nhập, mở màn hình có biểu tượng,
  xem không có lỗi `Content Security Policy`. Nếu sau này dùng `style` trong HTML tĩnh hoặc `innerHTML` có style,
  `style-src` sẽ chặn; React gán style qua CSSOM nên không bị chặn.
- Không thử bằng Docker trong lượt này: `docker build` chưa chạy, mới kiểm bằng đọc cấu hình.

## 3. Device Authorization Grant trong realm dev (L5)

- `deploy/keycloak/evg-dev-realm.json`, client `sshtrust-client`: bật `oauth2.device.authorization.grant.enabled`,
  `offline_access` là optional scope. Rủi ro: **phishing device code**. Kẻ tấn công khởi tạo device flow, dụ người dùng
  nhập mã trên trang Keycloak thật; token (kèm refresh token nếu có `offline_access`) rơi vào tay kẻ tấn công.
- File realm này **chỉ dùng cho dev**: không import vào môi trường dùng chung hay prod. Nó chứa client dev
  (confidential `sshtrust-ca` và `sshtrust-node-dev`, có secret dev) và cấu hình nới lỏng. Realm prod tạo bằng tay theo
  `deploy/README-node.md` (mục "Thiết lập trong Keycloak").
- Realm prod: tắt device grant trên `sshtrust-client` nếu không có máy không trình duyệt cần `login --device`; không cho
  `offline_access` vào client CLI; giữ `access.token.lifespan` ngắn; client iOS tách riêng (`keycloak.ios_client_id`), chỉ
  redirect `sshtrust://callback` và tắt device grant.
- Không đổi realm dev trong lượt này (theo yêu cầu).

## 4. Ghim phiên bản (L4): CHƯA làm, còn TODO

Không ghim digest `@sha256:` vì không xác minh được digest thật từ nguồn tin cậy trong lượt này (không gọi mạng, không chạy Docker).
Việc cần làm, theo từng ảnh và nơi dùng (ghim digest sau khi lấy từ registry chính thức trong môi trường có mạng):

- `golang:1.26-alpine`: `Dockerfile`, `deploy/sshd/Dockerfile`.
- `alpine:3.21`: `Dockerfile` (image CA chạy).
- `node:22-alpine`: `deploy/admin/Dockerfile` (build).
- `nginxinc/nginx-unprivileged:1.27-alpine`: `deploy/admin/Dockerfile` (chạy admin portal).
- `ubuntu:24.04`: `deploy/sshd/Dockerfile` (dev).
- `postgres:17`: `deploy/docker-compose.yml`, `deploy/docker-compose.prod.yml`, `deploy/docker-compose.keycloak.yml`.
- `hashicorp/vault:1.18`: `deploy/docker-compose.prod.yml`, `deploy/docker-compose.yml` (tùy chọn).
- `caddy:2.10-alpine`: `deploy/docker-compose.yml`, `deploy/docker-compose.prod.yml`.
- `cloudflare/cloudflared:2025.11.1`: `deploy/docker-compose.yml` (profile tunnel).
- `quay.io/keycloak/keycloak:26.4`: `deploy/docker-compose.keycloak.yml` (dev).
- `deploy/installtest/`: `BASE` do người chạy chọn (`debian:12`, `ubuntu:22.04`, `rockylinux:9`...), chỉ dùng để kiểm cài đặt.

GitHub Actions (`.github/workflows/ci.yml`): `actions/checkout@v4`, `actions/setup-go@v5`, `actions/setup-node@v4`. TODO ghim commit SHA
khi xác minh được SHA từ repo chính thức.

## 5. CI: đã thêm và còn thiếu

- Đã thêm job `admin` (không cần secret): `npm ci`, `npm run lint`, `npm test`, `npm run build` trong `web/admin`, Node 22 (khớp
  `deploy/admin/Dockerfile`).
- TODO `govulncheck`: chưa thêm vì không có module `golang.org/x/vuln` trong `go.mod` và không xác minh được phiên bản để ghim.
  Khi chọn được phiên bản, thêm bước `go run golang.org/x/vuln/cmd/govulncheck@<phiên bản> ./...` (hoặc đưa vào `tools`).
