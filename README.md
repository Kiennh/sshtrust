# SSHTrust

Xác thực SSH bằng **chứng chỉ OpenSSH ngắn hạn**, gắn với **người dùng Keycloak** và **thiết bị đã đăng ký**.
Hỗ trợ client Windows, macOS, Ubuntu, Android, iOS. Server chỉ cần OpenSSH.

Phương án kỹ thuật: [SSHTrust – Phương án kỹ thuật](https://claude.ai/artifact/6XQeXz6wVwrmf8A5A4gxWV)

## Cấu trúc

| Thư mục | Nội dung |
| --- | --- |
| `cmd/sshtrust-ca` | SSH CA + Device Registry API |
| `cmd/sshtrust` | Client desktop (Windows/macOS/Linux): `login`, `enroll`, `cert`, `status` |
| `cmd/sshtrust-node` | Agent trên server: đồng bộ User CA + KRL cho `sshd` |
| `internal/ca` | Ký chứng chỉ (LocalIssuer dev, VaultIssuer prod), sinh KRL |
| `internal/authn` | Xác minh access token Keycloak |
| `internal/policy` | Nhóm Keycloak → principal, TTL, step-up MFA, giới hạn khóa phần mềm |
| `internal/registry` | Thiết bị + lịch sử cert (Memory, PostgreSQL) |
| `internal/server` | HTTP API |
| `internal/api` | Kiểu dữ liệu dùng chung + proof-of-possession |
| `internal/agent` | Logic client: keystore, OIDC login (PKCE / Device Grant), ssh-agent |
| `migrations` | Schema PostgreSQL |
| `configs` | Cấu hình CA mẫu (dev, prod) |
| `deploy` | docker-compose dev, realm Keycloak dev, Vault, sshd, systemd |
| `api/openapi.yaml` | Đặc tả API |
| `mobile/ios`, `mobile/android` | App mobile (giai đoạn 3) |
| `gateway` | SSH gateway ghi phiên (giai đoạn 4) |
| `web/admin` | Admin portal (giai đoạn 2) |

## Chạy thử (dev)

Yêu cầu: Go 1.26+, Docker, `ssh-keygen`.

```bash
echo "127.0.0.1 keycloak" | sudo tee -a /etc/hosts
make up                       # Keycloak :8080, CA :8443, sshd :2222

go build -o bin/sshtrust ./cmd/sshtrust
export SSHTRUST_CA_URL=http://localhost:8443
export SSHTRUST_ISSUER=http://keycloak:8080/realms/evg-dev

bin/sshtrust login            # user: kien / kien
bin/sshtrust enroll           # thiết bị ở trạng thái pending
# duyệt thiết bị (kien thuộc nhóm /sshtrust/admins):
TOKEN=...                     # access token của admin
curl -X POST -H "Authorization: Bearer $TOKEN" localhost:8443/v1/admin/devices/<device-id>/approve
bin/sshtrust cert
ssh -p 2222 ubuntu-dev@localhost
```

Lưu ý stack dev:

- Migration trong `migrations/` (kể cả `0003_servers_grants.sql` và `0004_audit_events.sql`) chỉ được Postgres chạy **khi volume dữ liệu còn trống**. Đã có stack cũ thì chạy `make down` (xóa volume, mất dữ liệu dev) rồi `make up`; nếu không CA sẽ lỗi vì thiếu bảng.
- Realm Keycloak cũng chỉ được import khi khởi tạo: client mới trong `deploy/keycloak/evg-dev-realm.json` (ví dụ `sshtrust-admin` cho admin portal ở `http://localhost:5173`) cần `make down` rồi `make up`.
- `sshtrust-node` trong container sshd đăng nhập Keycloak bằng service account `sshtrust-node-dev` (secret dev trong realm), tự sinh `/etc/ssh/sshtrust/principals/ubuntu-dev` (nội dung `sshd-1:ubuntu-dev`) và gửi log đăng nhập về CA (`docker compose -f deploy/docker-compose.yml logs sshd`). Cấu hình prod: `deploy/README-node.md`.

## Client macOS

### Chạy thử từng bước

Đã kiểm chứng trên macOS arm64 với stack dev ở trên (`make up`, Docker Desktop đang chạy).

1. Thêm `keycloak` vào `/etc/hosts` (một lần, cần sudo). Issuer của realm dev là `http://keycloak:8080/...` nên cả client lẫn trình duyệt phải phân giải được tên này:

   ```bash
   echo "127.0.0.1 keycloak" | sudo tee -a /etc/hosts
   ```

2. Dựng stack dev và build client:

   ```bash
   make up                       # sinh khóa CA dev, chạy Keycloak :8080, CA :8443, sshd :2222
   go build -o bin/sshtrust ./cmd/sshtrust
   export SSHTRUST_CA_URL=http://localhost:8443
   export SSHTRUST_ISSUER=http://keycloak:8080/realms/evg-dev
   ```

   Có thể ghi hai biến trên vào `~/.sshtrust/config.json` (`ca_url`, `issuer`) thay cho `export`.

3. Đăng nhập — trình duyệt mở trang Keycloak, dùng tài khoản dev `kien` / `kien` (seed trong `deploy/keycloak/evg-dev-realm.json`). Máy không có trình duyệt thì dùng `bin/sshtrust login --device`:

   ```bash
   bin/sshtrust login
   ```

4. Đăng ký thiết bị. Thiết bị mới ở trạng thái `pending`, chưa xin được chứng chỉ:

   ```bash
   bin/sshtrust enroll
   bin/sshtrust status           # lấy device-id của dòng pending
   ```

5. Duyệt thiết bị. `kien` thuộc nhóm `/sshtrust/admins` nên dùng chính token của `kien` trong Keychain (token lưu dạng base64 của JSON). Lệnh trả `http=204` là thành công:

   ```bash
   DEVICE=<device-id>
   TOKEN=$(security find-generic-password -s sshtrust -w | base64 -d | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
   curl -s -X POST -H "Authorization: Bearer $TOKEN" -w 'http=%{http_code}\n' localhost:8443/v1/admin/devices/$DEVICE/approve
   ```

   Nếu có nhiều item `sshtrust` trong Keychain (nhiều thư mục trạng thái) thì thêm `-a <account>`; token hết hạn (`http=401`) thì chạy lại `bin/sshtrust login`.

6. Xin chứng chỉ rồi SSH. Chứng chỉ được nạp vào ssh-agent nên không cần `-i`:

   ```bash
   bin/sshtrust cert
   ssh -p 2222 ubuntu-dev@localhost
   ssh-keygen -L -f ~/.sshtrust/id_ecdsa-cert.pub    # xem KeyID, principal, hạn
   ```

   Kết quả mong đợi: `KeyID` là `kien@<device-id>`, principal `dev-team`, hạn 1 giờ (khóa phần mềm bị giới hạn TTL). Hết hạn thì chạy lại `bin/sshtrust cert`.

Lỗi thường gặp: `cannot resolve keycloak` hoặc trình duyệt không mở được trang đăng nhập → thiếu bước 1; `cert` bị từ chối, `status` vẫn hiện `pending` → chưa làm bước 5.

### Chi tiết

- Token Keycloak lưu trong **Keychain đăng nhập** (item `sshtrust`, qua `/usr/bin/security`, không cần cgo hay ký mã). Nếu Keychain không dùng được (khóa, phiên SSH, CI) thì tự rơi về `~/.sshtrust/token.json` (0600). `sshtrust logout` xóa cả hai.
- `enroll` gửi phiên bản macOS (`sw_vers`) và số serial phần cứng (`ioreg`) cho CA.
- Chứng chỉ được nạp vào `ssh-agent` của launchd (`SSH_AUTH_SOCK`) kèm thời hạn bằng thời hạn chứng chỉ; đồng thời ghi `~/.sshtrust/id_ecdsa-cert.pub` cho `ssh -i`.
- Khóa vẫn là **phần mềm** (`key_protection: software`, TTL bị giới hạn bởi `policy.software_key_*`). Secure Enclave chưa có — xem mục dưới.
- CA không tin `key_protection` do client tự khai: thiết bị chỉ được coi là khóa phần cứng (TTL dài, được principal prod/`software_key_denied`) khi CA đã xác minh attestation (`attested: true`). CA hiện chưa có bộ xác minh attestation thật, nên mọi thiết bị — kể cả khai `tpm`/`secure_enclave` — đều bị đối xử như khóa phần mềm.

Secure Enclave cần binary ký bằng Apple Developer ID + entitlement `keychain-access-groups` (một CLI trần sẽ nhận `errSecMissingEntitlement`), nên thuộc giai đoạn 2 cùng với đóng gói `.app`/notarize.

## Phát triển

```bash
make test      # unit test + race
make lint
make clients   # build client cho 5 mục tiêu desktop
```

## Quyết định đã chốt

- Keycloak: dùng **realm công ty**, thêm client `sshtrust-client` (public, PKCE, Device Grant) và `sshtrust-ca`.
- Host certificate (`POST /v1/hosts/sign`): **mỗi `sshtrust-node` một client Keycloak riêng** (confidential, chỉ bật Service accounts; tắt Standard flow và Direct access grants). Mỗi mục `policy.hosts` chỉ liệt kê hostname **chính xác** của node đó và ghim `subject` = sub của service account. Proof-of-possession không chứng minh quyền sở hữu hostname, nên glob dùng chung nghĩa là một node bị chiếm thì cả vùng bị chiếm; CA vẫn cho phép wildcard (dev) nhưng ghi log WARN lúc khởi động. Mẫu: `configs/ca.prod.example.yaml`.
- KRL (`GET /v1/krl`): `krl_version` trong header tăng đơn điệu (unix giây lúc sinh); node từ chối KRL có version nhỏ hơn bản đang cài.
- Khóa CA: giữ trong **HashiCorp Vault** (SSH secrets engine), CA chỉ quyết định ký gì.
- Chưa có MDM → thiết bị mới ở trạng thái `pending`, **admin duyệt**.
- **Ghi lại phiên** cho prod là bắt buộc → SSH gateway (giai đoạn 4).
- Mobile: app riêng là chính; chế độ tương thích Termius/JuiceSSH (khóa phần mềm, quyền hạn chế) là tùy chọn.
- Thời gian lưu audit log: cấu hình được (`audit.retention_days`).
- Hệ thống phải mở rộng được: CA stateless, chạy nhiều bản sau load balancer.
