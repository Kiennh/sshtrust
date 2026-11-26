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
bin/sshtrust admin devices --status pending
bin/sshtrust admin devices approve <device-id>
bin/sshtrust connect          # chọn server; hoặc: bin/sshtrust ssh sshd-1
```

Lưu ý stack dev:

- Migration trong `migrations/`: volume Postgres trống thì tự áp lúc khởi tạo; DB dev **đã có sẵn** thì chạy `make migrate` (áp các file chưa áp, ghi bảng `schema_migrations`, chạy lại an toàn, không cần `make down`). Nếu 0005 báo `node_client` dùng chung cho nhiều server, đặt `node_client = ''` cho các server thừa (`UPDATE servers SET node_client = '' WHERE name = '...'`) rồi chạy lại.
- Realm Keycloak cũng chỉ được import khi khởi tạo: client mới trong `deploy/keycloak/evg-dev-realm.json` (ví dụ `sshtrust-admin` cho admin portal ở `http://localhost:5173`) cần `make down` rồi `make up`.
- `sshtrust-node` trong container sshd đăng nhập Keycloak bằng service account `sshtrust-node-dev` (secret dev trong realm), tự sinh `/etc/ssh/sshtrust/principals/ubuntu-dev` (nội dung `sshd-1:ubuntu-dev`) và gửi log đăng nhập về CA (`docker compose -f deploy/docker-compose.yml logs sshd`). Cấu hình prod: `deploy/README-node.md`.

## Quản lý server, tài khoản và quyền truy cập

Quyền SSH được quản lý trong CA, không sửa tay trên server:

- **Server**: tên, hostname, port, môi trường (`dev|staging|prod`), các **account** đăng nhập trên server, và `node_client` (client Keycloak của `sshtrust-node` trên máy đó).
- **Quyền (grant)**: cho một **người dùng** hoặc một **nhóm** (role Keycloak `/ssh/<role>`) vào một account của một server, có thể kèm hạn và lý do. Chứng chỉ mang principal `<server>:<account>`.
- **Xóa quyền**: xóa grant (hoặc bớt account, xóa server) sẽ đưa chứng chỉ còn hạn mang principal đó vào KRL; người dùng xin lại chứng chỉ sẽ không còn principal đó. `sshtrust-node` đồng bộ file principals (`/etc/ssh/sshtrust/principals/<account>`) từ CA mỗi phút.
- Server `prod` và account `root` là nhạy cảm: TTL ngắn, cần MFA (step-up), không cấp cho khóa phần mềm ở `prod`.

Admin (nhóm `/sshtrust/admins`) quản lý ở hai nơi:

| Nơi | Cách dùng |
| --- | --- |
| Admin portal (`web/admin`) | `cd web/admin && npm install && npm run dev` → http://localhost:5173. Màn hình: Servers, Quyền, Người dùng, Thiết bị, Chứng chỉ, **Log truy cập**. Xem `web/admin/README.md`. |
| CLI | `sshtrust admin servers add --name sshd-1 --host localhost --port 2222 --env dev --account ubuntu-dev`<br>`sshtrust admin grant add --server sshd-1 --account ubuntu-dev --user kien --expires 8h`<br>`sshtrust admin grant rm <id>`, `sshtrust admin devices approve <id>`, `sshtrust admin access <user>` |

Dev có sẵn server `sshd-1` và quyền nhóm `dev-team` → `sshd-1:ubuntu-dev` (seed trong `configs/ca.dev.yaml`).

### Log truy cập

CA ghi audit cho cấp/từ chối chứng chỉ, thao tác quản trị và thiết bị. Nếu `sshtrust-node` chạy với `-ship-logins` (xem `deploy/README-node.md`), các lần **đăng nhập SSH thật** cũng được gửi về; CA đánh dấu `verified` khi serial và `KeyID` khớp chứng chỉ đã cấp.

- Admin: màn hình **Log truy cập** trong portal (lọc theo người dùng, server, account, thiết bị, serial, thời gian; xuất CSV), hoặc `sshtrust admin audit --user kien --server sshd-1 --since 24h`.
- Người dùng xem log của chính mình: `sshtrust log`.
- Thời gian lưu: `audit.retention_days`.

## Dùng hằng ngày (client desktop)

```bash
sshtrust servers                 # server mình được vào (tên, env, account, cần MFA?)
sshtrust connect                 # chọn server/account bằng bộ chọn: gõ để lọc, ↑/↓, Enter
sshtrust ssh sshd-1              # hoặc: sshtrust ssh ubuntu-dev@sshd-1 -- -L 8080:localhost:80
sshtrust cert -s sshd-1:ubuntu-dev   # chỉ xin chứng chỉ, không mở ssh
sshtrust log                     # lịch sử truy cập của mình
```

`sshtrust ssh` tự xin chứng chỉ khi thiếu hoặc sắp hết hạn, rồi chạy `ssh` thật.

**Autocomplete** (tên lệnh, cờ, server, account; đọc cache cục bộ nên nhanh, không gọi mạng):

```bash
source <(sshtrust completion bash)          # bash; thêm vào ~/.bashrc
sshtrust completion zsh > "${fpath[1]}/_sshtrust"   # zsh
sshtrust completion fish > ~/.config/fish/completions/sshtrust.fish
sshtrust completion powershell | Out-String | Invoke-Expression   # PowerShell
```

**Dùng `ssh <tên-server>.sshtrust` thuần OpenSSH** (kèm autocomplete của shell cho `ssh`; hậu tố `.sshtrust` để alias không bao giờ trùng host thật, ví dụ `ssh sshd-1.sshtrust`): chạy `sshtrust sync-config --install` (hỏi xác nhận, sao lưu `~/.ssh/config`, thêm `Include ~/.sshtrust/ssh_config` ở đầu file; từ chối nếu một `Host` có sẵn trùng alias). Chứng chỉ không tự gia hạn theo cách này; hết hạn thì chạy `sshtrust cert -s <server>`.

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
