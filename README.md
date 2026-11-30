# SSHTrust

Xác thực SSH bằng **chứng chỉ OpenSSH ngắn hạn**, gắn với **người dùng Keycloak** và **thiết bị đã đăng ký**.
Hỗ trợ client Windows, macOS, Ubuntu, Android, iOS. Server chỉ cần OpenSSH.

Phương án kỹ thuật: [SSHTrust – Phương án kỹ thuật](https://claude.ai/artifact/6XQeXz6wVwrmf8A5A4gxWV)

## Cấu trúc

| Thư mục | Nội dung |
| --- | --- |
| `cmd/sshtrust-ca` | SSH CA + Device Registry API |
| `cmd/sshtrust` | Client desktop (Windows/macOS/Linux): `login`, `enroll`, `cert`, `status` |
| `cmd/sshtrust-node` | Agent trên server: đồng bộ User CA, KRL (thu hồi) và principals cho `sshd`; tùy chọn gửi log đăng nhập về CA (xem `deploy/README-node.md`) |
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
| `gateway` | SSH gateway ghi phiên (giai đoạn 4, chưa cài đặt; xem `gateway/README.md`) |
| `web/admin` | Admin portal (giai đoạn 2) |
| `docs` | [Các loại khóa và mức bảo vệ](docs/keys.md), kế hoạch (`docs/plans`) |

## Chạy thử (dev)

Yêu cầu: Go 1.26+, Docker (Compose v2, BuildKit), `ssh-keygen`, và một **Keycloak thật** (stack dev không còn chạy Keycloak local).

```bash
cp .env.example .env          # điền KEYCLOAK_ISSUER, IOS_CLIENT_ID (xem bên dưới); .env bị .gitignore
make up                       # postgres, CA :8443, admin portal http://localhost:5174

go build -o bin/sshtrust ./cmd/sshtrust
export SSHTRUST_CA_URL=http://localhost:8443   # chỉ cần ca_url: issuer, client_id, host_pattern tự lấy từ CA

bin/sshtrust login            # tài khoản Keycloak của bạn
bin/sshtrust enroll           # thiết bị ở trạng thái pending
# thiết bị mới ở trạng thái pending: admin (nhóm ADMIN_GROUP, mặc định /sshtrust/admins)
# duyệt trong admin portal, màn hình Thiết bị (CLI không còn lệnh admin)
bin/sshtrust connect          # chọn server
```

`make up` sinh khóa CA dev, sinh `deploy/.generated/ca.yaml` từ `configs/ca.dev.yaml` + `.env` (issuer, audience, nhóm, `public_url` từ `CA_PUBLIC_URL` nếu là https hoặc localhost; bỏ dữ liệu seed dev) rồi chạy compose với `--env-file .env`. Chạy compose bằng tay thì phải truyền `--env-file`: `docker compose --env-file .env -f deploy/docker-compose.yml ...`. `make down` dừng và xóa dữ liệu. `make up TUNNEL=quick` hoặc `CLOUDFLARE_TUNNEL_TOKEN` trong `.env` bật Cloudflare Tunnel (`deploy/README-tunnel.md`). `make up-real` là bí danh cũ của `make up`.

Điều kiện trên Keycloak thật (không có gì được tạo tự động; `deploy/keycloak/evg-dev-realm.json` không còn được compose dùng, chỉ giữ làm mẫu realm để import tay):

- Client **public `sshtrust-admin`** cho admin portal (đổi bằng `ADMIN_CLIENT_ID`): Authorization Code + PKCE S256, redirect URI `http://localhost:5174/*`, web origin `http://localhost:5174`. Với `ADMIN_API=true` thêm client **public `sshtrust-admin-elevated`** (`ADMIN_ELEVATED_CLIENT_ID`, access token ngắn hạn, scope mapping `manage-clients` + `view-users`) và các điều kiện Keycloak kèm theo: `deploy/README-node.md`, mục "Keycloak Admin API bằng token của admin".
- Client dùng để đăng nhập (admin portal, CLI, app iOS) có mapper **`groups`** (claim nhóm vào access token) và mapper **audience `sshtrust-ca`** (khớp `CA_AUDIENCE`).
- Origin `http://localhost:5174` của portal đã có trong `cors_origins` của `configs/ca.dev.yaml`; portal gọi CA ở `ADMIN_CA_URL` (mặc định `http://localhost:8443`).
- Đổi biến `VITE_*`/`ADMIN_*` thì build lại portal: chạy lại `make up` (đã có `--build`).

Lưu ý stack dev:

- Migration trong `migrations/`: volume Postgres trống thì tự áp lúc khởi tạo; DB dev **đã có sẵn** thì chạy `make migrate` (áp các file chưa áp, ghi bảng `schema_migrations`, chạy lại an toàn, không cần `make down`). Nếu 0005 báo `node_client` dùng chung cho nhiều server, đặt `node_client = ''` cho các server thừa (`UPDATE servers SET node_client = '' WHERE name = '...'`) rồi chạy lại.
- Không có dữ liệu mẫu: với Keycloak thật, server và quyền (grant) được tạo qua admin portal.
- **sshd dev (tùy chọn, profile `sshd`, mặc định không chạy):** cần client node (confidential, chỉ bật Service accounts, mapper audience `sshtrust-ca`) trên Keycloak thật và server tương ứng trong CA (`node_client` = `NODE_CLIENT_ID`, tên = `NODE_SERVER`); điền `NODE_CLIENT_ID`, `NODE_CLIENT_SECRET` (chỉ dev), `NODE_SERVER` trong `.env`, rồi `docker compose --env-file .env -f deploy/docker-compose.yml --profile sshd up -d --build sshd` (SSH ở `localhost:2222`). `sshtrust-node` trong container đăng nhập bằng service account đó, đồng bộ principals (`/etc/ssh/sshtrust/principals/<account>`) và gửi log đăng nhập về CA (`docker compose --env-file .env -f deploy/docker-compose.yml logs sshd`). Cấu hình prod: `deploy/README-node.md`.
- Cài node trên server mới bằng một lệnh: `curl -fsSL https://<ca>/install.sh | sudo SSHTRUST_CLIENT_ID=<node_client> SSHTRUST_CLIENT_SECRET_FILE=<file> bash` (lệnh có sẵn ở trang chi tiết server trong admin portal). CA chỉ phục vụ khi cấu hình `public_url` và `node_dist_dir`; chạy `make node-dist` để build binary node. Chi tiết, `--dry-run` và `--uninstall`: `deploy/README-node.md`.

## Quản lý server, tài khoản và quyền truy cập

Quyền SSH được quản lý trong CA, không sửa tay trên server:

- **Server**: tên, hostname (tên host certificate), `address` tùy chọn (IP hoặc tên DNS để kết nối; rỗng = nối thẳng hostname; không phải principal, không dính `host_allow`), port, môi trường (`dev|staging|prod`), các **account** đăng nhập trên server, và `node_client` (client Keycloak của `sshtrust-node` trên máy đó).
- **Quyền (grant)**: cho một **người dùng**, một **nhóm** (role Keycloak `/ssh/<role>`) hoặc **riêng một thiết bị** vào một account của một server, có thể kèm hạn và lý do. Chứng chỉ mang principal `<server>:<account>`. Grant thiết bị (`subject_type=device`, `subject` = ID thiết bị) chỉ đưa principal vào chứng chỉ khi ký từ đúng thiết bị đó (thuộc người gọi, đang `active`), cộng với grant người dùng/nhóm; thiết bị khác của cùng người dùng không nhận. Cấp cho thiết bị `pending` được và có hiệu lực khi thiết bị được duyệt; thiết bị `revoked` bị từ chối (409). `GET /v1/admin/grants` hỗ trợ phân trang bằng `limit` (1-500) và `cursor`, kèm header `X-Next-Cursor`, `X-Total-Count`; vắng `limit` thì trả đủ.
- **Xóa quyền**: xóa grant (hoặc bớt account, xóa server) sẽ đưa chứng chỉ còn hạn mang principal đó vào KRL; người dùng xin lại chứng chỉ sẽ không còn principal đó. `sshtrust-node` đồng bộ file principals (`/etc/ssh/sshtrust/principals/<account>`) từ CA mỗi phút.
- **Môi trường (`env`)** là thuộc tính của **từng server**, lưu trong bảng `servers` của CA (không có cấu hình môi trường riêng, không có "không gian" gộp nhiều server). Đặt khi tạo server và đổi ở admin portal (Servers → sửa; `PUT /v1/admin/servers/{id}`); dev tùy chọn gieo sẵn qua `seed.servers[].env` trong `configs/ca.dev.yaml`. Chính sách đọc `env` ở `internal/policy/access.go`:

  | env | Step-up MFA | TTL chứng chỉ | Khóa phần mềm |
  | --- | --- | --- | --- |
  | `dev` | không (trừ account `root`) | `policy.default_ttl` | cho phép, TTL tối đa `policy.software_key_ttl` |
  | `staging` | như `dev` (chưa có quy tắc riêng, dùng để phân biệt/lọc) | như `dev` | như `dev` |
  | `prod` | bắt buộc, mọi account | ngắn: `policy.sensitive_ttl` | từ chối; chỉ khóa phần cứng đã được CA xác minh attestation (xem [docs/keys.md](docs/keys.md)) |

  Đổi `env` (mọi chiều) là thao tác nguy hiểm: đòi đăng nhập lại bằng client nâng quyền và **thu hồi mọi chứng chỉ còn hạn** của các account trên server đó. Ngoài `env`, `policy.sensitive` / `policy.software_key_denied` (glob theo principal, mặc định `prod-*` và `root`) vẫn áp độc lập theo *tên* server: server tên `prod-*` bị coi nhạy cảm dù `env=dev`.
- Account `root` là nhạy cảm ở mọi môi trường: TTL ngắn, cần MFA (step-up).

Admin (nhóm `/sshtrust/admins`) quản lý **chỉ qua admin portal** (`web/admin`): `cd web/admin && npm install && npm run dev` → http://localhost:5173. Màn hình: Servers, Quyền, Người dùng, Thiết bị, Chứng chỉ, **Log truy cập**. Xem `web/admin/README.md`.

CLI `sshtrust` không còn nhóm lệnh `sshtrust admin ...`. CA chỉ nhận `/v1/admin/*` từ token của client admin portal (`keycloak.admin_portal_client`, bắt buộc ở mọi cấu hình, và `admin_elevated_client` nếu có); token của client CLI (`sshtrust-client`) luôn bị 403 dù admin đang đăng nhập CLI, nên một token CLI bị lộ không dùng được để quản trị. Thao tác tương ứng làm trong portal: duyệt thiết bị, tạo server và quyền, tra audit.

Ví dụ trong tài liệu dùng server `sshd-1` (profile `sshd` tùy chọn) và account `ubuntu-dev`: tạo chúng và quyền tương ứng qua portal vì stack dev với Keycloak thật không có seed.

### Tự tạo client Keycloak cho node (tùy chọn, mặc định tắt)

Bật bằng `keycloak.admin_api: true` (dev: `ADMIN_API=true`). CA **không còn service account** và không còn file secret nào: tạo, xóa và xoay client node gọi Keycloak Admin API bằng chính access token của admin đang đăng nhập portal (không lưu). `keycloak.admin_portal_client` (portal thường, chỉ `view-users`) luôn bắt buộc; bật `admin_api` thì bắt buộc khai thêm `keycloak.admin_elevated_client` (client nâng quyền, token ngắn hạn mang `manage-clients`), hai client phải khác nhau; `admin_reauth_max_age` (mặc định `5m`) là tuổi tối đa của lần đăng nhập cho thao tác nguy hiểm.

Tám thao tác nguy hiểm (tạo server có provision client node, đổi `node_client`, đổi env, xóa server, tạo phiên cài, xoay secret node, tạo grant, duyệt thiết bị) đòi đăng nhập lại bằng client nâng quyền; quá hạn hoặc sai client thì 401 `reauth_required`, chưa ghi gì. Token thiếu role thì Keycloak từ chối và CA trả 403 `keycloak_forbidden`.

- Secret client node chỉ hiện một lần (response tạo server, hoặc `POST /v1/admin/servers/{id}/node-client/rotate-secret`).
- Phiên cài `/i/<token>` **đọc** secret hiện tại của node (không xoay), CA giữ ciphertext mã hóa bằng install token; link `/i/` là credential: **không dán vào chat/email/ticket có xem trước link** (trình unfurl gửi GET tới link và có thể lấy mất secret mà node thật không biết; portal cảnh báo ngay chỗ copy). Nghi ngờ đã lộ thì xoay secret bằng nút "Tạo lại secret".
- Client ID đã tồn tại thì 409 (CA không nhận client có sẵn). Xóa server hoặc đổi `node_client` chỉ xóa client do SSHTrust tạo (attribute `sshtrust_server_id`), không bao giờ xóa client tạo tay.
- Keycloak lỗi thì thao tác trả lỗi (fail-closed); node đang chạy không bị ảnh hưởng.
- Reverse proxy/WAF/log không được ghi response body của `POST /v1/admin/servers`, `/i/*` và endpoint tìm người dùng.

Cấu hình Keycloak (4 điều kiện: role theo nhóm, scope mapping và tắt "Full scope allowed", claim `auth_time`, redirect URI), bảng endpoint và cách nâng cấp từ bản cũ (xóa `PROVISIONER_*`/`DIRECTORY_*` và client `sshtrust-provisioner`/`sshtrust-directory`, import lại realm): `deploy/README-node.md`, mục "Keycloak Admin API bằng token của admin (tùy chọn)" và "Thao tác nguy hiểm: client nâng quyền".

### Thư mục người dùng Keycloak (đi kèm `admin_api`)

Không còn khối `keycloak.directory` riêng. Khi `admin_api` bật, portal tìm người dùng khi thêm quyền bằng token thường của `admin_portal_client` (chỉ cần `view-users`), và `POST /v1/admin/grants` từ chối username không có hoặc bị vô hiệu hóa trên Keycloak (Keycloak lỗi thì 502, không tạo grant). `view-users` liệt kê được người dùng cả realm nên nên dùng realm riêng; CA giới hạn tìm kiếm (≥2 ký tự, tối đa 20 kết quả, 60 lần/phút mỗi admin). Kiểm tra chỉ chạy lúc tạo grant: grant gắn với username, nên user bị xóa rồi tạo lại cùng username vẫn kế thừa grant cũ. Chi tiết: `deploy/README-node.md`, mục "Keycloak Admin API bằng token của admin (tùy chọn)".

### Log truy cập

CA ghi audit cho cấp/từ chối chứng chỉ, thao tác quản trị và thiết bị. Nếu `sshtrust-node` chạy với `-ship-logins` (xem `deploy/README-node.md`), các lần **đăng nhập SSH thật** cũng được gửi về; CA đánh dấu `verified` khi serial và `KeyID` khớp chứng chỉ đã cấp.

- Admin: màn hình **Log truy cập** trong portal (lọc theo người dùng, server, account, thiết bị, serial, thời gian; xuất CSV).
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

Đã kiểm chứng trên macOS arm64 với stack dev cũ (Keycloak local); luồng hiện tại dùng Keycloak thật (xem "Chạy thử (dev)").

1. Chuẩn bị `.env` (`cp .env.example .env`, điền `KEYCLOAK_ISSUER`, `IOS_CLIENT_ID`: đây là cấu hình của CA, client không phải nhập) và đảm bảo client đăng nhập trên Keycloak có mapper `groups` và audience `sshtrust-ca`. Không cần sửa `/etc/hosts`.

2. Dựng stack dev và build client:

   ```bash
   make up                       # sinh khóa CA dev, chạy postgres, CA :8443, admin portal :5174
   go build -o bin/sshtrust ./cmd/sshtrust
   export SSHTRUST_CA_URL=http://localhost:8443
   ```

   Client CHỈ có một thứ để nhập: `ca_url` (`sshtrust ca add <ca_url>`, hoặc đặt `SSHTRUST_CA_URL`; mỗi CA là một profile, xem [Nhiều CA](#nhiều-ca)). `issuer`, `client_id` và `host_pattern` không còn cấu hình được ở client: client gọi `GET <ca_url>/v1/client-config` (công khai; CLI và app macOS dùng `platform=desktop`, app iOS dùng `platform=ios`) và lấy từ CA. `client_id` là khóa `keycloak.client_id` của CA (mặc định `sshtrust-client`; app iOS dùng `keycloak.ios_client_id`, trống = `keycloak.client_id`), `host_pattern` là host_allow hiệu lực ∪ hostnames của `policy.hosts` (endpoint công khai nên lộ tên/IP chính xác của các máy đó; `expose_host_pattern: false` trong ca.yaml để tắt, khi đó client không ghi `@cert-authority` và không ép host cert — host chưa có cert vẫn dùng TOFU — còn app iOS không xác minh được host key; client không bao giờ dùng `*` làm mặc định). `client-config` còn trả `required_acr` (API 0.15.0; giá trị `policy.required_acr`, vắng khi là `none`): client gửi nó làm `acr_values` lúc đăng nhập để Keycloak step-up MFA, nếu không token không đạt acr và principal nhạy cảm bị từ chối. Cache 12 giờ ở `~/.sshtrust/profiles/<tên>/discovery.json`; `sshtrust login` luôn lấy mới; cache cũ chỉ dùng khi CA lỗi mạng/5xx và tối đa 7 ngày. Chỉ dùng `https` (`http` chỉ cho localhost). Tin cậy issuer giờ bằng tin cậy kênh TLS tới CA (không còn ghim phía client; cố ý, đã cân nhắc): ai kiểm soát phản hồi `/v1/client-config` (proxy/tunnel đứng trước CA, chứng chỉ TLS của host CA) chọn được trang đăng nhập cho mọi client, nên bảo vệ kỹ lớp đứng trước CA. Production nên đặt `keycloak.ios_client_id` riêng (chỉ redirect `sshtrust://callback`, tắt device grant). Token đăng nhập gắn với `issuer` + `client_id`: nếu CA đổi issuer, client xóa token cục bộ và yêu cầu `sshtrust login` lại, không gửi refresh/revoke tới issuer mới. Breaking so với bản trước: các khóa `issuer`/`client_id`/`host_pattern` trong `config.json` bị bỏ qua và biến mất ở lần ghi kế tiếp; `SSHTRUST_ISSUER`/`SSHTRUST_CLIENT_ID`/`SSHTRUST_HOST_PATTERN` bị bỏ qua (kèm cảnh báo). CA đời cũ chưa có `/v1/client-config` (API < 0.11.0; iOS cần ≥ 0.12.0) không dùng được: nâng CA trước. Token cũ chưa gắn issuer bị xóa (login lại một lần) trừ khi đã có cache discovery khớp.

3. Đăng nhập — trình duyệt mở trang Keycloak, dùng tài khoản Keycloak của bạn. Máy không có trình duyệt thì dùng `bin/sshtrust login --device`:

   ```bash
   bin/sshtrust login
   ```

4. Đăng ký thiết bị. Thiết bị mới ở trạng thái `pending`, chưa xin được chứng chỉ:

   ```bash
   bin/sshtrust enroll
   bin/sshtrust status           # lấy device-id của dòng pending
   ```

5. Duyệt thiết bị (cần tài khoản thuộc nhóm `ADMIN_GROUP`): dùng admin portal (http://localhost:5174) hoặc chính token trong Keychain. Lệnh trả `http=204` là thành công:

   ```bash
   DEVICE=<device-id>
   TOKEN=$(security find-generic-password -s sshtrust -w | base64 -d | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
   curl -s -X POST -H "Authorization: Bearer $TOKEN" -w 'http=%{http_code}\n' localhost:8443/v1/admin/devices/$DEVICE/approve
   ```

   Nếu có nhiều item `sshtrust` trong Keychain (nhiều thư mục trạng thái) thì thêm `-a <account>`; token hết hạn (`http=401`) thì chạy lại `bin/sshtrust login`.

6. Xin chứng chỉ rồi SSH (cần server và quyền đã tạo trong CA; với sshd dev tùy chọn xem "Chạy thử (dev)"). Chứng chỉ được nạp vào ssh-agent nên không cần `-i`:

   ```bash
   bin/sshtrust cert
   ssh -p 2222 ubuntu-dev@localhost                  # chỉ khi bật profile sshd
   ssh-keygen -L -f ~/.sshtrust/id_ecdsa-cert.pub    # xem KeyID, principal, hạn
   ```

   Kết quả mong đợi: `KeyID` là `<username>@<device-id>`, hạn 1 giờ (khóa phần mềm bị giới hạn TTL). Hết hạn thì chạy lại `bin/sshtrust cert`.

Lỗi thường gặp: trình duyệt không mở được trang đăng nhập → kiểm tra `KEYCLOAK_ISSUER` (https, trình duyệt phân giải được); CA trả 401 → thiếu mapper audience `sshtrust-ca` (xem `deploy/README-tunnel.md`, mục xử lý sự cố); `cert` bị từ chối, `status` vẫn hiện `pending` → chưa làm bước 5.

### Nhiều CA

Một máy dùng được nhiều CA cùng lúc (ví dụ `https://trust-dev.wpublishing.io` và `https://trust.wpublishing.io`). Mỗi CA là một **profile** với token, khóa thiết bị, chứng chỉ, cache và Host CA riêng, nằm ở `~/.sshtrust/profiles/<tên>/`; danh sách ở `~/.sshtrust/profiles.json`.

```sh
sshtrust ca add https://trust-dev.wpublishing.io            # tên mặc định: trust-dev (trùng thì trust-dev-2)
sshtrust ca add https://trust.wpublishing.io --name prod
sshtrust ca list                                              # TÊN, MẶC ĐỊNH, THIẾT BỊ, CA
sshtrust ca default prod                                      # CA dùng khi không có --ca
sshtrust login --ca trust-dev                                 # mỗi CA đăng nhập và enroll riêng
sshtrust servers                                              # gộp server của mọi CA (cột CA)
sshtrust ssh --ca prod sshd-1                                 # server trùng tên ở nhiều CA: chọn CA
sshtrust ca remove prod                                       # thu hồi thiết bị ở CA rồi xóa profile (--local: chỉ xóa cục bộ)
```

- Lệnh làm việc với một CA (`login`, `enroll`, `cert`, `status`, `unenroll`, `logout`, `log`) chọn CA theo `--ca <tên|url>`, rồi biến `SSHTRUST_CA`, rồi `SSHTRUST_CA_URL` (chỉ chọn profile có địa chỉ đó; không bao giờ tạo profile, CA chưa có thì báo lỗi kèm `ca add`), rồi CA mặc định; có đúng một CA thì dùng nó; có nhiều CA mà không có mặc định thì báo lỗi kèm danh sách.
- `servers`, `connect`, `ssh`, `status` (không `--ca`) và `sync-config` đọc mọi CA (`--ca` hoặc `SSHTRUST_CA` thu hẹp về một CA); một CA lỗi mạng được báo rồi bỏ qua, các CA còn lại vẫn chạy. `~/.sshtrust/ssh_config` có một nhóm `Host` cho mỗi CA với khóa và `known_hosts` riêng; server trùng tên giữa hai CA không có `Host` trong ssh_config (dùng `sshtrust ssh --ca <CA> <server>`).
- Hai CA có `host_pattern` chồng nhau bị từ chối (không ghi Host CA cho phần chồng, `ca add` không thêm CA đó, `sync-config` dừng); tên hai CA được nêu trong thông báo.
- Trạng thái của bản một-CA cũ (file nằm thẳng trong `~/.sshtrust`) được chuyển vào `profiles/<tên>/` ở lần chạy đầu, không mất khóa hay token; cần chạy lại `sshtrust sync-config` để cập nhật `ssh_config`. Ngoại lệ: nếu `config.json` cũ không có `ca_url` nhưng có `SSHTRUST_CA_URL`, lần di trú đó lấy địa chỉ từ biến môi trường để tạo profile; ngoài di trú, biến môi trường không bao giờ tạo profile.

### Chi tiết

- Token Keycloak lưu trong **Keychain đăng nhập** (item `sshtrust`, qua `/usr/bin/security`, không cần cgo hay ký mã). Nếu Keychain không dùng được (khóa, phiên SSH, CI) thì tự rơi về `~/.sshtrust/profiles/<tên>/token.json` (0600). `sshtrust logout` xóa cả hai, đồng thời thu hồi refresh token và mở trình duyệt để kết thúc phiên SSO Keycloak (lần `login` sau sẽ hỏi lại mật khẩu); dùng `sshtrust logout --local` trên máy không có trình duyệt để chỉ xóa cục bộ. App macOS/iOS đăng xuất theo cách tương tự.
- `enroll` gửi phiên bản macOS (`sw_vers`) và số serial phần cứng (`ioreg`) cho CA.
- Chứng chỉ được nạp vào `ssh-agent` của launchd (`SSH_AUTH_SOCK`) kèm thời hạn bằng thời hạn chứng chỉ; đồng thời ghi `~/.sshtrust/profiles/<tên>/id_ecdsa-cert.pub` cho `ssh -i`.
- Khóa của CLI `sshtrust`: trên macOS, khi enroll lần đầu CLI dùng **Secure Enclave** (`key_protection: secure_enclave`) nếu tìm thấy binary phụ `sshtrust-se` cạnh `sshtrust` (dựng bằng `apple/macos/build-helper.sh`, không cần Developer ID); thiếu binary hoặc máy không có Secure Enclave thì rơi về khóa **phần mềm** (`software`, TTL bị giới hạn bởi `policy.software_key_*`) kèm một dòng thông báo. Đặt `SSHTRUST_KEY_PROTECTION=software` để tắt. Thiết bị đã enroll giữ nguyên loại khóa; muốn đổi thì `sshtrust unenroll` (thu hồi thiết bị ở CA rồi xóa cả khóa trong chip; `--yes` bỏ hỏi, `--local` chỉ xóa cục bộ) rồi enroll lại (thiết bị mới cần admin duyệt). Khóa trong chip không xuất được nên `sshtrust ssh` chạy `ssh` như tiến trình con, kèm ssh-agent tạm (mỗi kết nối hiện một hộp Touch ID); `ssh -i` và `sshtrust sync-config` không dùng được với loại khóa này. Các loại khóa, mức bảo vệ và việc CA chưa có bộ xác minh attestation (nên hiện mọi thiết bị bị đối xử như khóa phần mềm): xem [docs/keys.md](docs/keys.md).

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
- Thu hồi chứng chỉ host (API 0.13.0): cert host còn hạn bị đánh dấu thu hồi (cờ `host_certs.revoked`) khi xóa server, đổi `hostname`, đổi hoặc bỏ `node_client`, hoặc xoay secret của client node. CA phát KRL của Host CA tại `GET /v1/krl/host` (công khai, cache 5 giây, có giới hạn tần suất theo IP). **Phía client chưa dùng KRL này** (CLI và app chưa tải và áp `RevokedHostKeys`): đang làm, chưa xong. Cho tới khi xong, thu hồi host cert chỉ có hiệu lực với bên nào tự dùng KRL host. Chi tiết và hợp đồng cho client: [docs/keys.md](docs/keys.md) mục 9.
- Khóa CA: giữ trong **HashiCorp Vault** (SSH secrets engine), CA chỉ quyết định ký gì.
- Khóa: ECDSA P-256 duy nhất; `prod` chỉ nhận khóa phần cứng đã attested; CA không tin `key_protection` tự khai. Chi tiết và trạng thái cài đặt: [docs/keys.md](docs/keys.md).
- Chưa có MDM → thiết bị mới ở trạng thái `pending`, **admin duyệt**.
- **Ghi lại phiên** cho prod là yêu cầu, nhưng hiện **chưa có**: SSH gateway (giai đoạn 4) chưa được cài đặt (`gateway/` mới có README, chưa có mã). Vùng prod hiện CHƯA có ghi phiên và chưa có cơ chế ép phiên prod đi qua gateway (policy chưa gán `source-address`). Đây là điều kiện chặn trước khi mở prod nếu yêu cầu ghi phiên còn hiệu lực. Việc cần làm: cài gateway fail-closed và luật policy gán `source-address` = IP gateway cho principal prod, kèm test. Xem [gateway/README.md](gateway/README.md).
- Mobile: app riêng là chính; chế độ tương thích Termius/JuiceSSH (khóa phần mềm, quyền hạn chế) là tùy chọn.
- Thời gian lưu audit log: cấu hình được (`audit.retention_days`).
- Hệ thống phải mở rộng được: CA stateless, chạy nhiều bản sau load balancer.
