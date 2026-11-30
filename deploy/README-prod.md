# Production: ghi chú vận hành và việc còn dở (hạ tầng)

Tài liệu này bổ sung cho `deploy/vault/README.md` (Vault, token CA), `deploy/README-node.md` (node, Keycloak Admin API)
và `deploy/README-tunnel.md`. Các mục dưới là kết quả rà soát bảo mật hạ tầng.

## 1. Build image: secret không vào build context

- `.dockerignore` ở gốc repo loại `.env*`, `deploy/prod`, `deploy/dev-secrets`, `deploy/.generated`, `.git`, `bin`, `web`,
  `apple`, `mobile`, `gateway`, `docs`, `**/*.pem|key|p12|pfx`. Đây là lưới an toàn thứ hai.
- `Dockerfile` (CA) và `deploy/sshd/Dockerfile` chỉ `COPY` đường dẫn Go cần thiết (allowlist), không `COPY . .`.
  Image CA cần `deploy/embed.go` và `deploy/install-node.sh` (package `deploy` nhúng script cài đặt).
- Image CA cũng chứa binary `sshtrust-node` (linux amd64 và arm64, tĩnh) và `SHA256SUMS` tại `/opt/sshtrust/dist`, build
  trong stage `node-dist` của `Dockerfile` từ cùng commit với CA. `/dl/*` của CA phục vụ từ đó. Stage này cần
  `cmd/sshtrust-node` và `internal/`. Thư mục `bin/dist` của máy host KHÔNG còn được dùng cho prod.
- Khi thêm package Go mới đọc file từ repo lúc build, thêm đường dẫn đó vào allowlist. Build sẽ lỗi rõ ràng nếu quên.
- `deploy/admin/Dockerfile` dùng `deploy/admin/Dockerfile.dockerignore` (`.env*`, `node_modules`, `dist`).

## 2. CSP và HSTS cho admin portal (L3)

- **Một nơi phát CSP: nginx của image admin** (`deploy/admin/Dockerfile`), cho cả dev và prod. Caddy prod (`deploy/prod/Caddyfile`)
  KHÔNG đặt CSP, chỉ chuyển tiếp header của upstream. Lý do: trước đây CSP có hai nguồn (Caddy lấy `KEYCLOAK_ISSUER` lúc chạy,
  nginx lấy `VITE_OIDC_ISSUER` lúc build); lệch nhau hoặc khác `/` cuối làm vỡ đăng nhập mà không báo lỗi. Giờ issuer của CSP và của
  bundle là MỘT biến lúc build (`make prod-build`), nên không lệch được. `KEYCLOAK_ISSUER` không còn cần lúc chạy.
- Issuer phải là `https://<sso>/realms/<realm>` KHÔNG có `/` cuối: `make prod-check` và `make prod-build` từ chối nếu có. Dockerfile
  còn tự bỏ `/` cuối (lưới an toàn) và từ chối ký tự ngoài `A-Za-z0-9._~%:/-` trong issuer/CA URL (không được chèn vào CSP).
- CSP: `default-src 'self'`; `connect-src 'self'` + issuer + CA (nếu khác origin); `frame-src 'self'` + issuer; `form-action 'self'`;
  `img-src 'self' data:`; `frame-ancestors 'none'`; `base-uri 'none'`; `object-src 'none'`. `frame-src 'self'` là BẮT BUỘC: portal
  gia hạn token ngầm bằng iframe (`automaticSilentRenew`, oidc-client-ts), Keycloak chuyển iframe về `silent_redirect_uri` (mặc định
  = `redirect_uri`, cùng origin portal), và điều hướng iframe cũng bị `frame-src` chặn nếu thiếu `'self'`. Portal không submit form
  ra ngoài, nên `form-action 'self'` không chặn gì hợp lệ.
- HSTS `max-age=31536000` ở mức site (Caddy), không có `includeSubDomains`/`preload`.
- Chưa kiểm chứng trong trình duyệt: silent renew và CSP chưa được chạy thật với Keycloak. Kiểm: đăng nhập, để token hết hạn (hoặc
  `access.token.lifespan` ngắn) rồi thao tác, không có lỗi `Content Security Policy` trong console.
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
- **Keycloak dev phơi ra ngoài (R5-03):** `deploy/docker-compose.keycloak.yml` có admin mặc định `admin/admin` và user mẫu `kien/kien` trong repo. `make keycloak-up` từ chối khi `KC_ADMIN_PASSWORD` chưa đặt hoặc vẫn là `admin`, với MỌI `KC_PUBLIC_URL` (R6-04: nếu dựng tunnel tới `127.0.0.1:8180` mà quên đổi `KC_PUBLIC_URL` thì admin/admin vẫn chạy được từ Internet). Dev cục bộ: `export KC_ADMIN_PASSWORD='<mật khẩu khác admin>'` một lần trước `make keycloak-up` (lệnh này không đọc `.env`). Khi đặt sau tunnel: vẫn phải xóa/đổi user `kien` và chặn `/admin`, `/realms/master` ở tunnel (ví dụ Cloudflare Access); việc này không do script kiểm.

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

## 6. Sau reverse proxy: `http.trusted_proxies` (M2) — BẮT BUỘC

CA đứng sau Caddy. Mặc định CA không tin `X-Forwarded-For`, nên mọi request tới CA mang IP của container Caddy. Hậu quả nếu quên khai khối này:

- Giới hạn tần suất theo IP (`/dl/*`, `/install.sh`, `/i/*`, `/v1/client-config`, `/v1/krl*`) thành **một ngân sách chung** cho cả Internet: một người ngoài vài chục request/phút làm mọi node và client nhận 429.
- Cột `remote_addr` của audit và `issued_certs` chỉ ghi IP của Caddy: mất dấu vết ai đã làm gì.

**Cách làm (người vận hành tự tạo `deploy/prod/ca.yaml`, không có script sinh file này):**

1. `cp configs/ca.prod.example.yaml deploy/prod/ca.yaml`.
2. Trong `ca.yaml`, bỏ comment khối `http:` và khai ĐÚNG IP cố định của Caddy trong mạng `proxy` (compose ghim `198.18.250.2`):

   ```yaml
   http:
     trusted_proxies: ["198.18.250.2/32"]
   ```

   Chỉ `/32` của Caddy, **không** khai cả dải `198.18.250.0/28`: gateway host `198.18.250.1` và IP CA `198.18.250.3` không được tin. Dòng comment trong mẫu ghi `172.18.0.0/16` chỉ là ví dụ chung; **không** dùng nó cho compose này. Giá trị được viết thẳng, không đọc từ biến môi trường (`expandEnv` không áp cho khóa này).
3. Kiểm sau khi `up`: `docker network inspect sshtrust-prod_proxy` phải có `Subnet` = `198.18.250.0/28`, và container `caddy` có IP `198.18.250.2`, `ca` có IP `198.18.250.3` (IP ghim trong compose, không đổi khi restart). Mạng `proxy` chỉ có Caddy và CA; không thêm service khác vào đó.
4. Kiểm hiệu lực: sau một thao tác có audit từ máy ngoài (đăng nhập admin portal), `remote_addr` trong audit phải là IP công khai của máy đó, không phải `198.18.250.x`.

**Phía Caddy:** không đặt `trusted_proxies` cho Caddy khi không có CDN hay tunnel. Khi đó `reverse_proxy` ghi đè `X-Forwarded-For` của client bằng IP peer mà Caddy thấy (đúng điều CA cần).

**Tunnel đi qua docker-proxy: mọi client gộp một ngân sách (chưa sửa mặc định):**

- **Hiện tượng.** Cổng publish của Caddy (`127.0.0.1:8000` cho tunnel trên host, hoặc đường IPv6/loopback qua `docker-proxy`) đưa
  kết nối tới Caddy với nguồn là IP gateway của mạng compose (`198.18.250.1` cho `proxy`, `198.18.251.1` cho `portal`), không phải
  IP client. Caddy ghi đè `X-Forwarded-For` bằng IP đó; CA không tin gateway nên coi gateway là client duy nhất. Hậu quả: rate limit
  (`/dl/*`, `/install.sh`, `/i/*`, `/v1/client-config`, `/v1/krl*`) gộp cho toàn bộ tunnel, và audit chỉ ghi IP gateway.
- **Cách đo.** Thực hiện một thao tác có audit qua tunnel (đăng nhập portal hoặc `sshtrust login`), rồi xem cột `remote_addr` của
  audit trong DB. Nếu là `198.18.250.1`/`198.18.251.1` (hoặc `198.18.25x.x` không phải IP client) thì đang bị gộp. Nếu là IP client
  thật thì đường đó không bị ảnh hưởng. Gateway của từng mạng: `docker network inspect sshtrust-prod_proxy` (hoặc `_portal`).
- **Cách xử lý (làm có chủ đích, không mặc định):**
  1. Đưa `cloudflared` vào mạng `portal` (đích `http://caddy:80`), KHÔNG vào `proxy`: `proxy` chỉ có Caddy và CA (mục 3).
     Khi đó Caddy thấy IP cloudflared, không phải gateway; vẫn cần bước 2 để IP client thật đến CA.
  2. Cấu hình Caddy tin đúng dải/IP của nguồn tunnel: khối `servers { trusted_proxies static <dải cụ thể> }` trong
     `deploy/prod/Caddyfile` (khối này CHƯA có trong repo). Rồi thêm ĐÚNG dải đó vào `http.trusted_proxies` của `deploy/prod/ca.yaml`
     (cùng cảnh báo `/32` ở trên: không dải rộng). Đo lại `remote_addr` sau khi đổi.
  3. Song song: rate limiting/WAF ở Cloudflare (như `deploy/README-tunnel.md`). Đây là lớp duy nhất giảm tải cho tới khi bước 1-2 xong.
- **Chưa kiểm chứng:** không chạy Docker/Caddy/cloudflared trong lượt này; hành vi gateway và `X-Forwarded-For` ở trên là suy ra
  từ cấu hình compose và cần đo trên máy thật.

**Cảnh báo:**

- **Chỉ khai `/32` của Caddy.** Không dùng `/0`, không dùng cả dải `198.18.250.0/28`, không dùng cả mạng công ty hay VPC: mọi IP được tin sẽ đặt được `X-Forwarded-For` tùy ý mà proxy không ghi đè. Nếu đổi IP Caddy trong compose thì đổi cả `trusted_proxies` trong `ca.yaml`, không thì CA rơi về ngân sách chung.
- **CA không được truy cập trực tiếp từ ngoài mạng proxy.** Compose không publish cổng của `ca`; không thêm `ports:` cho `ca`, không đưa IP của CA ra mạng công ty hay LB khác. Gateway phía host (`198.18.250.1`) không được tin, nhưng tiến trình trên host vẫn có thể kết nối thẳng tới `198.18.250.3:8443` và tự khai `X-Forwarded-For` (CA chỉ tin peer `198.18.250.2`, nên request từ gateway bị coi là client của chính nó, không giả được IP Caddy). Vẫn giữ host chỉ có người vận hành tin cậy truy cập được.
- **Sau Cloudflare Tunnel hoặc CDN:** nguồn mà Caddy thấy là tunnel/CDN, không phải client. Cần cả hai: Caddy tin dải đó (khối `servers { trusted_proxies static ... }` trong `deploy/prod/Caddyfile`) **và** dải đó nằm trong `http.trusted_proxies` của CA. Cách này làm CA tin thêm nguồn ngoài, nên phải viết lại `/32` thành dải cụ thể. Chưa kiểm chứng cấu hình này trong repo (không chạy Caddy thật); đo `remote_addr` và log Caddy trước khi tin.

**Chưa kiểm chứng:** lượt này không chạy Docker, nên subnet, mạng compose và hành vi X-Forwarded-For của Caddy chỉ kiểm bằng đọc cấu hình. Cần `docker compose config` và bước kiểm mục 3-4 trên môi trường thật.

## 7. Cổng publish, bind và firewall

Lên prod: `make prod-check` rồi `make prod-up` (dùng `deploy/prod/.env`). `prod-check` kiểm `SSHTRUST_SITE`, `SSHTRUST_HTTP_BIND`,
`SSHTRUST_REGISTRY`, `POSTGRES_PASSWORD` (>= 16 ký tự, chỉ `A-Za-z0-9`: được ghép thẳng vào DSN của CA) và có `deploy/prod/ca.yaml`. Chạy `docker compose ... up` tay thì bỏ qua bước này.

- **Mặc định `SSHTRUST_HTTP_BIND=127.0.0.1`** (compose và `.env.example`). Cổng 8000/44300 của Caddy chỉ nghe loopback của host.
- **`SSHTRUST_SITE=:80` (sau tunnel/LB):** bind BẮT BUỘC `127.0.0.1`. Caddy nói HTTP thuần (không TLS), nên bind `0.0.0.0` sẽ phơi
  HTTP ra mọi giao diện và đi vòng WAF/Access của Cloudflare. `prod-check` từ chối giá trị khác.
- **`SSHTRUST_SITE` là hostname (Caddy tự cấp TLS):** đặt `SSHTRUST_HTTP_BIND=0.0.0.0`. **Việc dở:** Let's Encrypt kết nối tới cổng
  80/443 công khai, còn compose publish 8000/44300 trên host. Phải có DNAT `80 -> 8000` và `443 -> 44300` trên host (iptables/nftables),
  hoặc đổi cổng publish trong compose. Chưa kiểm chứng ACME (không chạy Docker). Hostname với bind `127.0.0.1` chỉ đúng khi có
  reverse proxy trên host; `prod-check` cảnh báo trường hợp này.
- **Docker và ufw:** Docker ghi rule publish vào chain `DOCKER` trước các rule của ufw/firewalld, nên `ufw deny 8000` KHÔNG chặn cổng
  publish. Cách chặn đúng là bind loopback (mặc định ở đây). Muốn lọc theo nguồn thì làm ở chain `DOCKER-USER`, không dựa vào ufw.
- Chưa kiểm chứng trong repo: `prod-check` và các hàm `envcheck.sh` được test bằng `deploy/envcheck_test.sh` (chạy trong `make lint`),
  còn compose và bind thật chưa chạy được (không có Docker trong lượt này).
- **`tmpfs` /tmp của CA (R5-01):** rootfs CA chỉ đọc, mà `BuildKRL` dựng KRL bằng `ssh-keygen -k` trong thư mục tạm (`/tmp`); thiếu `/tmp` ghi được thì `GET /v1/krl` trả 500 và thu hồi không có hiệu lực. `deploy/compose_tmpfs_test.sh` (trong `make lint`) giữ ràng buộc này.

## 8. Nâng cấp: migrate TRƯỚC khi chạy CA (R6-01)

Thứ tự bắt buộc khi có phiên bản mới:

1. Build và đẩy image: `make prod-build prod-push` (hoặc image đã có trên registry), `SSHTRUST_TAG` khớp phiên bản.
2. Checkout đúng commit của phiên bản đó trên máy chạy compose. **Migration đọc từ `../migrations` của checkout trên host** (không nằm trong image), nên checkout phải khớp image.
3. `make prod-migrate`: kiểm `.env`/`ca.yaml` như `prod-up`, đưa `postgres` lên và chờ healthy, rồi chạy `sshtrust-migrate` trong container (áp các file `migrations/*.sql` chưa áp, idempotent).
4. `make prod-up`: lại chạy migrate (an toàn, không làm gì nếu đã đủ), rồi `up -d` toàn bộ.

**Node và `node_dist_dir` (đổi từ bản trước):** trước đây compose prod mount `${SSHTRUST_NODE_DIST:-../bin/dist}` vào `/dist`,
nên binary node phụ thuộc vào thư mục trên máy chạy compose và có thể cũ hơn CA. Giờ binary nằm trong image (cùng lần build), nên:
- `ca.yaml` phải có `node_dist_dir: /opt/sshtrust/dist` (mẫu `configs/ca.prod.example.yaml` đã đặt sẵn). Copy mẫu mới hoặc sửa tay
  `deploy/prod/ca.yaml`. `make prod-check` và `make prod-up` từ chối `node_dist_dir: /dist` (ca.yaml cũ) và từ chối `public_url`
  bật mà thiếu dòng này.
- Biến `SSHTRUST_NODE_DIST` trong `.env` không còn tác dụng: xóa khỏi `deploy/prod/.env` nếu có.
- Muốn cài node bản mới cho server: build và đẩy image CA mới (`make prod-build prod-push`), rồi `make prod-up`. Không cần
  `make node-dist` trên máy prod.
- Kiểm sau khi lên: `docker compose -f deploy/docker-compose.prod.yml exec ca sh -c 'cd /opt/sshtrust/dist && sha256sum -c SHA256SUMS'`
  (phải in `OK` cho cả hai binary) và `curl -fsS https://<site>/dl/SHA256SUMS` (khi `public_url` đã bật).

Quên bước 3 (CA mới với DB cũ): CA kiểm schema khi khởi động, thiếu migration thì **dừng với thông báo rõ** và `restart: unless-stopped` thử lại. Không có dữ liệu bị hỏng; làm lại `make prod-migrate`. Nâng cấp DB có sẵn không cần `make down`.

## 9. Log, đĩa và giám sát (R6-01)

- **Xoay log (bắt buộc, có kiểm tĩnh).** Mọi service trong `deploy/docker-compose.prod.yml` dùng `logging: { driver: local, max-size: 10m, max-file: 5 }`
  (tối đa khoảng 50 MB log mỗi container). Lý do: driver mặc định `json-file` KHÔNG có giới hạn; CA ghi một dòng WARN cho mỗi bearer token
  sai, nên đĩa có thể đầy. Khi đĩa đầy: Postgres không ghi được, audit device của Vault từ chối **mọi** request (vault/README mục 5),
  nên không thu hồi và không ký được chứng chỉ. `deploy/compose_prod_test.sh` (trong `make lint`) đỏ nếu bất kỳ service nào bỏ khối này.
  Lưu ý: driver `local` lưu dạng nén, `docker compose logs` và `docker logs` vẫn đọc được; công cụ thu log đọc trực tiếp file
  `json-file` (promtail, fluent-bit tail file) thì phải đổi sang đọc qua Docker API hoặc đổi driver: cân nhắc khi thêm log shipper.
- **Đĩa host.** Giám sát dung lượng phân vùng Docker (`/var/lib/docker`) và volume `vault_data`, `vault_logs`, `pgdata`. Cảnh báo ở
  ~80%. Audit log của Vault (`vault_logs`) không tự xoay: xem vault/README mục 5 (logrotate + `docker compose ... kill -s HUP vault`).
- **Giám sát dịch vụ.** `/healthz` của CA không phản ánh token Vault (chủ đích, vault/README mục 6). Cảnh báo tối thiểu:
  - 5xx của CA trong log (`docker compose ... logs ca`), đặc biệt ERROR `vault rejected the CA token`, `vault token renewal failed`;
  - `docker compose ... ps` có service không `healthy`/`restarting` (CA restart lặp = thiếu migration, thiếu token hoặc Vault sealed);
  - Vault sealed (`/v1/sys/health` trả 503, hoặc `vault status` trong container theo vault/README mục 0 và 8).
- **Chưa kiểm chứng:** không chạy Docker trong lượt này; kiểm tĩnh bằng `compose_prod_test.sh`. Cần `docker compose config` và đo đĩa thật.

## 10. Cổng không publish (R6-03)

- Compose prod chỉ publish cổng của `caddy` (8000/44300 trên `SSHTRUST_HTTP_BIND`). `postgres`, `vault`, `ca`, `admin` không có `ports:`.
  `deploy/compose_prod_test.sh` giữ ràng buộc này (không service nào publish 8200; postgres và vault không có `ports:`).
- Admin thao tác Vault bằng `docker compose exec vault ...` (vault/README mục 0), không qua cổng host. Lý do: cổng loopback vẫn cho
  user cục bộ không đặc quyền gọi `sys/init` trước admin.
- Không thêm `extends:`, `include:`, YAML anchor hay merge (`<<:`) vào file prod: test tĩnh (`deploy/compose_lib.sh`) đỏ khi có,
  vì parser của test không hiểu các dạng này và có thể báo xanh sai.
