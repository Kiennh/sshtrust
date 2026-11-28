# Dev với Keycloak thật và Cloudflare Tunnel

Mục đích: iPhone/app iOS gọi CA qua HTTPS công khai, đăng nhập bằng Keycloak thật. Chỉ dùng để thử.

## Cảnh báo bảo mật (CA phơi ra internet)

- Chỉ bật tunnel khi đang thử; tắt bằng `make down` hoặc `docker compose --env-file .env -f deploy/docker-compose.yml --profile tunnel stop cloudflared` (quick tunnel: `cloudflared-quick`).
- Giữ `auto_approve: false` trong `configs/ca.dev.yaml`: thiết bị mới phải được admin duyệt.
- `ADMIN_GROUP` chỉ gồm người thật sự là admin; mọi thành viên nhóm này gọi được admin API từ internet.
- Khóa CA dev (`deploy/dev-secrets/`) KHÔNG dùng cho prod; ai tin CA dev này thì tin chứng chỉ do nó ký.
- CA có rate limit theo IP cho `/install.sh` (mặc định 120 lần/phút) và `/dl/*` (binary node, 10 lần/phút), chỉnh bằng `rate_limits` trong cấu hình CA. Nhưng sau tunnel mọi client dùng chung MỘT khóa `RemoteAddr` (CA không tin `X-Forwarded-For`), nên một client có thể ăn hết hạn mức của tất cả; đặt rate limiting/WAF ở Cloudflare nếu để tunnel mở lâu.
- CA vẫn chỉ bind `127.0.0.1:8443` trên máy; chỉ `cloudflared` (mạng compose) truy cập CA.
- Không ghi token/secret vào compose hay README; token chỉ nằm trong `.env` (đã bị .gitignore).

## Named tunnel (hostname cố định, cần tài khoản Cloudflare)

1. Cloudflare Zero Trust -> Networks -> Tunnels -> Create a tunnel (Cloudflared) -> đặt tên -> copy token.
2. Tab Public Hostname: thêm hostname (vd `ca-dev.example.com`), Service = `http://ca:8443` (đúng như vậy, không phải localhost).
3. `cp .env.example .env`, điền `KEYCLOAK_ISSUER`, `IOS_CLIENT_ID`, `CLOUDFLARE_TUNNEL_TOKEN`, và `CA_PUBLIC_URL=https://<hostname>`.
   `make real-config` ghi giá trị này vào `public_url` của `deploy/.generated/ca.yaml`, nên `install.sh` và lệnh cài node trỏ đúng hostname tunnel (không còn `localhost:8443`). Giá trị `http://` không phải localhost bị bỏ qua kèm thông báo.
   Client (app iOS, CLI, app macOS) không cần nhập issuer hay client ID: chỉ nhập CA URL.
4. `make up` (có token thì tự bật `--profile tunnel`).
5. Kiểm tra: `curl https://<hostname>/healthz` trả `ok`.

### Phơi admin portal qua cùng tunnel (tùy chọn)

Portal chạy ở `http://localhost:5174` (container `admin`, nginx cổng 8080 trong mạng compose). Muốn vào từ ngoài:

1. Tab Public Hostname của tunnel: thêm hostname thứ hai (vd `admin-dev.example.com`), Service = `http://admin:8080`.
2. `.env`: `ADMIN_PUBLIC_URL=https://admin-dev.example.com` (origin, không có đường dẫn hay `/` cuối) và
   `ADMIN_CA_URL=https://<hostname CA>` (trình duyệt phải gọi được CA từ bên ngoài; giá trị này nhúng vào bundle).
3. Keycloak, client `sshtrust-admin`: thêm Valid redirect URI `https://admin-dev.example.com/*`, Valid post logout
   redirect URI cùng mẫu và Web origin `https://admin-dev.example.com` (portal lấy redirect URI từ origin của trang nên không cần build lại).
   Web origin là bắt buộc: trình duyệt gọi thẳng `/protocol/openid-connect/token` của Keycloak, thiếu origin này thì
   đăng nhập lỗi `blocked by CORS policy: No 'Access-Control-Allow-Origin' header`. Origin không có `/` cuối hay đường dẫn.
   Nếu Keycloak đứng sau reverse proxy, proxy không được xóa header CORS hay chặn preflight `OPTIONS`.
4. `make up`: `make real-config` thêm `ADMIN_PUBLIC_URL` vào `cors_origins` của CA (ca.yaml sinh ra), `--build` đóng lại bundle với `ADMIN_CA_URL` mới.

Lưu ý bảo mật: portal là giao diện quản trị; mọi người trong `ADMIN_GROUP` dùng được từ internet. Nên đặt Cloudflare Access
(SSO/IP allowlist) trước hostname này. Tunnel không thêm lớp xác thực nào cho portal.

## Quick tunnel (không cần tài khoản)

`make up TUNNEL=quick`, rồi lấy URL:
`docker compose --env-file .env -f deploy/docker-compose.yml logs cloudflared-quick | grep trycloudflare`.
URL đổi mỗi lần chạy: app iOS phải nhập lại CA URL.

## `make up` làm gì

- Đọc `.env`; fail nếu thiếu `KEYCLOAK_ISSUER`/`IOS_CLIENT_ID` hoặc issuer không phải `https://`.
- Sinh `deploy/.generated/ca.yaml` từ `configs/ca.dev.yaml` (đổi issuer, audience, admin_group, group_prefix; phần còn lại giữ nguyên).
- Chạy `postgres`, `ca`, `admin` (admin portal, http://localhost:5174) (+ cloudflared) từ `deploy/docker-compose.yml` với `--env-file .env`. Không còn Keycloak local trong compose. `sshd` dev là profile tùy chọn `sshd` (cần client node trên Keycloak thật, xem `.env.example`).
- `make up-real` vẫn chạy được nhưng đã deprecated (alias của `make up`).

## Cấu hình app iOS

Người dùng chỉ nhập CA URL = `CA_PUBLIC_URL` (https). Issuer, client ID và host pattern app lấy từ
`GET <CA URL>/v1/client-config` (công khai, không token). Client ID iOS là `IOS_CLIENT_ID` trong `.env`
(`make real-config` ghi vào `keycloak.ios_client_id`; public client, PKCE S256, redirect `sshtrust://callback`).
Kiểm tra: `curl https://<hostname>/v1/client-config` trả issuer và client_id khớp `.env`.

## Xử lý sự cố

- CA trả 401 `token không hợp lệ`: lý do chi tiết chỉ có trong log CA, xem
  `docker logs sshtrust-ca-1 2>&1 | grep "token rejected"` (trường `err`). Nguyên nhân thường gặp:
  - `expected audience "sshtrust-ca" got [...]`: access token thiếu `aud: sshtrust-ca` → thêm mapper
    Audience (Included Client Audience = `sshtrust-ca`, bật Add to access token) vào client scope của
    client đăng nhập trong Keycloak.
  - `id token issued by a different provider`: issuer lệch → dùng cùng một URL Keycloak ở app, CA và `.env`.
  - `token is expired`: đăng nhập lại; kiểm tra đồng hồ máy.
