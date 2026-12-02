# Dựng môi trường phát triển

Ngôn ngữ: Tiếng Việt · [English](../../en/dev/dev-setup.md)

## 1. Chạy thử (dev)

Yêu cầu: Go 1.26+, Docker (Compose v2, BuildKit), `ssh-keygen`, và một **Keycloak thật** (stack dev không còn chạy Keycloak local).

```bash
cp .env.example .env          # điền KEYCLOAK_ISSUER, IOS_CLIENT_ID (xem bên dưới); .env bị .gitignore
make up                       # postgres, CA :8443, admin portal http://localhost:5174

go build -o bin/sshtrust ./cmd/sshtrust
export SSHTRUST_CA_URL=http://localhost:8443   # chỉ cần ca_url: issuer, client_id, host_pattern tự lấy từ CA

bin/sshtrust login            # tài khoản Keycloak của bạn
bin/sshtrust enroll           # thiết bị ở trạng thái pending
# admin (nhóm ADMIN_GROUP, mặc định /sshtrust/admins) duyệt trong admin portal, màn hình Thiết bị
bin/sshtrust connect          # chọn server
```

`make up` sinh khóa CA dev, sinh `deploy/.generated/ca.yaml` từ `configs/ca.dev.yaml` + `.env` (issuer, audience, nhóm, `public_url` từ `CA_PUBLIC_URL` nếu là https hoặc localhost; bỏ dữ liệu seed dev) rồi chạy compose với `--env-file .env`. Chạy compose bằng tay thì phải truyền `--env-file`: `docker compose --env-file .env -f deploy/docker-compose.yml ...`. `make down` dừng và xóa dữ liệu. `make up TUNNEL=quick` hoặc `CLOUDFLARE_TUNNEL_TOKEN` trong `.env` bật Cloudflare Tunnel ([`deploy/README-tunnel.md`](../../../deploy/README-tunnel.md)). `make up-real` là bí danh cũ của `make up`.

## 2. Điều kiện trên Keycloak thật

Không có gì được tạo tự động; `deploy/keycloak/evg-dev-realm.json` không còn được compose dùng, chỉ giữ làm mẫu realm để import tay.

- Client **public `sshtrust-admin`** cho admin portal (đổi bằng `ADMIN_CLIENT_ID`): Authorization Code + PKCE S256, redirect URI `http://localhost:5174/*`, web origin `http://localhost:5174`. Với `ADMIN_API=true` thêm client **public `sshtrust-admin-elevated`** (`ADMIN_ELEVATED_CLIENT_ID`, access token ngắn hạn, scope mapping `manage-clients` + `view-users`) và các điều kiện Keycloak kèm theo: xem [`deploy/README-node.md`](../../../deploy/README-node.md), mục "Keycloak Admin API bằng token của admin".
- Client dùng để đăng nhập (admin portal, CLI, app iOS) có mapper **`groups`** (claim nhóm vào access token) và mapper **audience `sshtrust-ca`** (khớp `CA_AUDIENCE`).
- Origin `http://localhost:5174` của portal đã có trong `cors_origins` của `configs/ca.dev.yaml`; portal gọi CA ở `ADMIN_CA_URL` (mặc định `http://localhost:8443`).
- Đổi biến `VITE_*`/`ADMIN_*` thì build lại portal: chạy lại `make up` (đã có `--build`).

## 3. Lưu ý stack dev

- **Migration** trong `migrations/`: volume Postgres trống thì tự áp lúc khởi tạo; DB dev **đã có sẵn** thì chạy `make migrate` (áp các file chưa áp, ghi bảng `schema_migrations`, chạy lại an toàn, không cần `make down`). Nếu 0005 báo `node_client` dùng chung cho nhiều server, đặt `node_client = ''` cho các server thừa (`UPDATE servers SET node_client = '' WHERE name = '...'`) rồi chạy lại.
- **Không có dữ liệu mẫu:** với Keycloak thật, server và quyền (grant) được tạo qua admin portal. Ví dụ trong tài liệu dùng server `sshd-1` (profile `sshd` tùy chọn) và account `ubuntu-dev`: tạo chúng và quyền tương ứng qua portal.
- **sshd dev (tùy chọn, profile `sshd`, mặc định không chạy):** cần client node (confidential, chỉ bật Service accounts, mapper audience `sshtrust-ca`) trên Keycloak thật và server tương ứng trong CA (`node_client` = `NODE_CLIENT_ID`, tên = `NODE_SERVER`); điền `NODE_CLIENT_ID`, `NODE_CLIENT_SECRET` (chỉ dev), `NODE_SERVER` trong `.env`, rồi:

  ```bash
  docker compose --env-file .env -f deploy/docker-compose.yml --profile sshd up -d --build sshd   # SSH ở localhost:2222
  docker compose --env-file .env -f deploy/docker-compose.yml logs sshd
  ```

  `sshtrust-node` trong container đăng nhập bằng service account đó, đồng bộ principals (`/etc/ssh/sshtrust/principals/<account>`) và gửi log đăng nhập về CA. Cấu hình prod: [`deploy/README-node.md`](../../../deploy/README-node.md).
- **Cài node trên server mới bằng một lệnh:** `curl -fsSL https://<ca>/install.sh | sudo SSHTRUST_CLIENT_ID=<node_client> SSHTRUST_CLIENT_SECRET_FILE=<file> bash` (lệnh có sẵn ở trang chi tiết server trong admin portal). CA chỉ phục vụ khi cấu hình `public_url` và `node_dist_dir`; chạy `make node-dist` để build binary node. Chi tiết, `--dry-run` và `--uninstall`: [`deploy/README-node.md`](../../../deploy/README-node.md).

## 4. Admin portal ở chế độ dev riêng

```bash
cd web/admin && npm install && npm run dev      # http://localhost:5173
```

Xem [`web/admin/README.md`](../../../web/admin/README.md) (biến môi trường, màn hình, cấu trúc mã).

## 5. Kiểm tra trước khi commit

```bash
make test      # unit test + race
make lint
make clients   # build client cho 5 mục tiêu desktop
```

Với `web/admin`: `npm run lint && npm test && npm run build`. Chỉ sửa `.md` thì không cần chạy. Quy trình commit và phân vùng agent: `CLAUDE.md`.

## 6. Lỗi thường gặp

- Trình duyệt không mở được trang đăng nhập → kiểm tra `KEYCLOAK_ISSUER` (https, trình duyệt phân giải được).
- CA trả 401 → thiếu mapper audience `sshtrust-ca` (xem [`deploy/README-tunnel.md`](../../../deploy/README-tunnel.md), mục xử lý sự cố).
- `cert` bị từ chối, `status` vẫn hiện `pending` → admin chưa duyệt thiết bị trong portal.
