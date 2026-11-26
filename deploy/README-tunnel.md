# Dev với Keycloak thật và Cloudflare Tunnel

Mục đích: iPhone/app iOS gọi CA qua HTTPS công khai, đăng nhập bằng Keycloak thật. Chỉ dùng để thử.

## Cảnh báo bảo mật (CA phơi ra internet)

- Chỉ bật tunnel khi đang thử; tắt bằng `make down` hoặc `docker compose -f deploy/docker-compose.yml --profile tunnel stop cloudflared` (quick tunnel: `cloudflared-quick`).
- Giữ `auto_approve: false` trong `configs/ca.dev.yaml`: thiết bị mới phải được admin duyệt.
- `ADMIN_GROUP` chỉ gồm người thật sự là admin; mọi thành viên nhóm này gọi được admin API từ internet.
- Khóa CA dev (`deploy/dev-secrets/`) KHÔNG dùng cho prod; ai tin CA dev này thì tin chứng chỉ do nó ký.
- CA hiện CHƯA có rate limit (đã kiểm tra `internal/server`, `internal/config`); nên đặt rate limiting/WAF ở Cloudflare nếu để tunnel mở lâu.
- CA vẫn chỉ bind `127.0.0.1:8443` trên máy; chỉ `cloudflared` (mạng compose) truy cập CA.
- Không ghi token/secret vào compose hay README; token chỉ nằm trong `.env` (đã bị .gitignore).

## Named tunnel (hostname cố định, cần tài khoản Cloudflare)

1. Cloudflare Zero Trust -> Networks -> Tunnels -> Create a tunnel (Cloudflared) -> đặt tên -> copy token.
2. Tab Public Hostname: thêm hostname (vd `ca-dev.example.com`), Service = `http://ca:8443` (đúng như vậy, không phải localhost).
3. `cp .env.example .env`, điền `KEYCLOAK_ISSUER`, `IOS_CLIENT_ID`, `CLOUDFLARE_TUNNEL_TOKEN`, và `CA_PUBLIC_URL=https://<hostname>`.
4. `make up-real` (có token thì tự bật `--profile tunnel`).
5. Kiểm tra: `curl https://<hostname>/healthz` trả `ok`.

## Quick tunnel (không cần tài khoản)

`make up-real TUNNEL=quick`, rồi lấy URL:
`docker compose -f deploy/docker-compose.yml logs cloudflared-quick | grep trycloudflare`.
URL đổi mỗi lần chạy: app iOS phải nhập lại CA URL.

## `make up-real` làm gì

- Đọc `.env`; fail nếu thiếu `KEYCLOAK_ISSUER`/`IOS_CLIENT_ID` hoặc issuer không phải `https://`.
- Sinh `deploy/.generated/ca.yaml` từ `configs/ca.dev.yaml` (đổi issuer, audience, admin_group, group_prefix; phần còn lại giữ nguyên).
- Chạy `postgres`, `ca` (+ cloudflared) với `deploy/docker-compose.real.yml`. Keycloak local và `sshd` dev KHÔNG chạy: sshd/node dev dùng token Keycloak local (`sshtrust-node-dev`) nên không xác thực được với Keycloak thật.
- Yêu cầu Docker Compose >= 2.24 (tag `!override`).

## Cấu hình app iOS

CA URL = `CA_PUBLIC_URL` (https); Issuer = `KEYCLOAK_ISSUER`; Client ID = `IOS_CLIENT_ID`
(public client, PKCE S256, redirect `sshtrust://callback`).

## Xử lý sự cố

- CA trả 401 `token không hợp lệ`: lý do chi tiết chỉ có trong log CA, xem
  `docker logs sshtrust-ca-1 2>&1 | grep "token rejected"` (trường `err`). Nguyên nhân thường gặp:
  - `expected audience "sshtrust-ca" got [...]`: access token thiếu `aud: sshtrust-ca` → thêm mapper
    Audience (Included Client Audience = `sshtrust-ca`, bật Add to access token) vào client scope của
    client đăng nhập trong Keycloak.
  - `id token issued by a different provider`: issuer lệch → dùng cùng một URL Keycloak ở app, CA và `.env`.
  - `token is expired`: đăng nhập lại; kiểm tra đồng hồ máy.
