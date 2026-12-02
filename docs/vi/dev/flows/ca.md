# Luồng của CA server

Tài liệu này rà soát mã thật của CA server (`internal/server`, `internal/policy`, `internal/ca`, `internal/registry`, `internal/authn`, `internal/keycloakadmin`, `internal/config`, `cmd/sshtrust-ca`, `migrations`) tại commit `619a5c8`. API 0.15.0. Mỗi sơ đồ khớp với mã tại thời điểm rà soát; chỗ mã khác tài liệu hiện có được ghi trong mục "Chỗ mã khác tài liệu" ở cuối tệp.

Participant dùng chung: U = Người dùng, C = Client CLI sshtrust, ADM = Admin portal (trình duyệt), KC = Keycloak, CA = CA server, DB = Registry (PostgreSQL), V = Vault, N = Node agent, S = Server SSH (sshd), SH = Script cài node (install.sh).

Quy ước mã lỗi chung (áp cho mọi luồng sau xác thực, không lặp lại từng luồng):

- 401 `thiếu bearer token` hoặc `token không hợp lệ`; từ cùng một IP, quá `auth_failed_per_minute` (mặc định 120) thì request thất bại đó nhận 429 kèm `Retry-After` (xem 3.2).
- 429 `quá nhiều yêu cầu` kèm `Retry-After` khi vượt rate limit riêng của endpoint.
- 500 `internal error` khi lỗi DB/Vault/Keycloak không phân loại (chi tiết chỉ ở log CA).
- Audit từ chối (`Result=denied`) đi qua `auditDenial`: tối đa 20 sự kiện/phút/sub (`DenyAuditPerMinute`), phần vượt chỉ ghi log.

## 3. Luồng CA server

### 3.1 Khởi động CA và tắt êm

Chuẩn bị và kiểm tra môi trường trước khi lắng nghe: cấu hình, token Vault, `ssh-keygen`, Keycloak discovery, signer, store, seed, thu hồi chứng chỉ của thiết bị admin-attested khi cờ tắt, job nền, rồi serve với shutdown êm.

Endpoint: không có (tiến trình `cmd/sshtrust-ca`, cờ `-config`, mặc định `/etc/sshtrust/ca.yaml`).

```mermaid
sequenceDiagram
participant CA as CA server
participant KC as Keycloak
participant V as Vault
participant DB as Registry (PostgreSQL)
CA->>CA: config.Load + Validate + LogWarnings
CA->>CA: xóa biến môi trường DSN khỏi tiến trình
CA->>CA: signer vault thì đọc SSHTRUST_VAULT_TOKEN rồi xóa biến
CA->>CA: CheckKRLBuild dựng KRL thử bằng khóa tạm
CA->>KC: NewVerifier discovery issuer, timeout 10 giây
KC-->>CA: JWKS và metadata
alt signer vault
CA->>V: Init đọc public_key mount user và host
V-->>CA: khóa User CA và Host CA
CA-->>CA: go RunTokenRenewal
else signer local
CA->>CA: NewLocalIssuer nạp khóa file, cảnh báo chỉ dev
end
CA->>DB: NewPostgresStore Ping, DSN rỗng thì MemoryStore
CA->>DB: ApplySeed servers và grants nếu seed.enabled
CA->>DB: RevokeAdminAttestedCerts nếu admin_attestation tắt
CA-->>CA: go RunAuditRetention mỗi giờ
CA-->>CA: go RunInstallSessionCleanup mỗi 10 phút
CA->>CA: ListenAndServe hoặc ListenAndServeTLS
CA->>CA: SIGINT hoặc SIGTERM thì Shutdown chờ tối đa 15 giây
```

Mã nguồn: `cmd/sshtrust-ca/main.go:main,serve,takeVaultToken`; `internal/ca/krl.go:CheckKRLBuild`; `internal/authn/keycloak.go:NewVerifier`; `internal/ca/vault.go:Init`; `internal/server/seed.go:ApplySeed`; `internal/server/attest.go:RevokeAdminAttestedCerts`.

Nhánh lỗi và luật an toàn:

- Mọi lỗi giai đoạn khởi động gọi `fatal` (thoát mã 1): cấu hình sai, thiếu token Vault, `ssh-keygen` không dùng được hoặc thư mục tạm không ghi được (R5-01), Keycloak không trả discovery, Vault không đọc được public key, hai CA dùng chung một khóa (`errSharedCAKey`), seed lỗi, `RevokeAdminAttestedCerts` lỗi.
- `HostCAPublicKey()` rỗng thì chỉ log WARN, phản hồi ký bỏ `host_ca`, `/v1/krl/host` trả 404.
- Không có `public_url` thì `/install.sh`, `/i/*`, `/dl/*` trả 404. Có `keycloak.admin_api` thì `NodeClients` và `Directory` được nối vào.
- Shutdown quá 15 giây thì `srv.Close()` và trả lỗi `tắt máy: request đang chạy chưa xong`.
- `Limits` chỉ nối bốn tham số từ cấu hình (`install_per_minute`, `client_config_per_minute`, `node_binary_per_minute`, `krl_per_minute`); các giới hạn còn lại dùng mặc định (xem "Chỗ mã khác tài liệu").
- `PostgresStore.CheckSchema` có trong mã nhưng `main.go` không gọi (xem "Chỗ mã khác tài liệu").
- Audit: `device.attest_revoked_policy` (chỉ khi có cert bị thu hồi), `server.create` và `grant.create` nguồn `seed`.

### 3.2 Xác thực token JWT và chặn lỗi xác thực theo IP

Bước chung của mọi endpoint có khóa: lấy bearer, xác minh JWT với JWKS Keycloak, gom log lỗi và đếm lỗi theo IP.

Endpoint: middleware `s.auth(...)` của mọi route trừ các route công khai (xem bảng tra cứu).

```mermaid
sequenceDiagram
participant C as Client CLI sshtrust
participant CA as CA server
participant KC as Keycloak
C->>CA: request kèm Authorization Bearer token
CA->>CA: BearerToken lấy token từ header
alt thiếu bearer
CA->>CA: authFailed ghi log mức Debug
CA-->>C: 401 thiếu bearer token
else có token
CA->>KC: Verify chữ ký, iss, aud sshtrust-ca, exp qua JWKS cache
KC-->>CA: khóa theo kid, kid lạ thì tải lại JWKS
CA->>CA: kiểm typ là Bearer, có sub và preferred_username
CA->>CA: đọc realm_access.roles, lỗi định dạng thì coi như không có role
alt token hợp lệ
CA->>CA: gắn Identity và raw token vào context
CA->>CA: chuyển sang handler hoặc middleware kế tiếp
else token sai
CA->>CA: authFailed đếm theo ipKey, cổng log 1 dòng mỗi phút mỗi IP
CA-->>C: 401 token không hợp lệ
end
end
CA-->>C: 429 Retry-After khi IP vượt ngân sách lỗi
```

Mã nguồn: `internal/server/server.go:auth`; `internal/server/authfail.go:authFailed,logAuthFailure`; `internal/authn/keycloak.go:Verify,parseRealmRoles`; `internal/server/clientip.go:ipKey,clientAddr`.

Nhánh lỗi và luật an toàn:

- 401 cho thiếu bearer, token sai chữ ký/hết hạn/sai `aud`, `typ` khác `Bearer` (ID token, refresh token bị từ chối), thiếu `sub` hoặc `preferred_username`. Thông điệp trả client luôn chung chung, lý do thật chỉ ở log CA (đã che token, cắt 512 ký tự).
- 429 khi IP đã dùng hết `AuthFailedPerMinute` lỗi trong cửa sổ 1 phút: chỉ request thất bại bị ảnh hưởng, token đúng không bao giờ bị chặn.
- Khóa IP (`ipKey`): IPv4 theo địa chỉ, IPv6 theo /64. `X-Forwarded-For` chỉ được tin khi peer nằm trong `http.trusted_proxies`; duyệt từ phải sang trái, bỏ qua proxy tin cậy, quá 32 hop hoặc phần tử không parse được thì dùng địa chỉ peer.
- `realm_access` hỏng không làm hỏng cả token: coi như không có role, ghi WARN.
- Cổng log: 1 dòng mỗi IP mỗi phút, trần chung 300 dòng mỗi phút, tối đa 10 000 khóa theo dõi (đầy thì dùng ô tràn).

### 3.3 Chuỗi middleware phân quyền (human, admin, fresh, auditedAdmin) và CORS

Các lớp lọc quyết định ai được gọi endpoint nào. Mọi lỗi quyền là 403 (hoặc 401 cho đăng nhập lại).

Endpoint: bọc quanh các route `/v1/*`; CORS bọc toàn bộ mux.

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: OPTIONS preflight kèm Origin
CA-->>ADM: 204 nếu Origin nằm trong cors_origins, ngược lại 403
ADM->>CA: request Bearer token của client portal
CA->>CA: auth xác minh JWT
CA->>CA: human từ chối token service account
CA->>CA: admin kiểm nhóm AdminGroup
CA->>CA: admin kiểm AdminPortalClient đã cấu hình
CA->>CA: admin kiểm azp là client portal hoặc elevated
CA->>CA: admin kiểm token portal không mang manage-clients khi có elevated
CA->>CA: gắn raw token cho Keycloak Admin API
alt route nguy hiểm dùng fresh
CA->>CA: có elevated thì azp phải là client elevated
CA->>CA: auth_time phải có, tuổi trong max_age và không quá 30 giây ở tương lai
CA-->>ADM: 401 reauth_required kèm WWW-Authenticate nếu quá cũ
end
CA->>DB: handler thực thi
alt auditedAdmin và kết quả 403 chưa vào handler
CA->>DB: ghi audit denied qua auditDenial
end
CA-->>ADM: phản hồi kèm header CORS cho origin hợp lệ
```

Mã nguồn: `internal/server/server.go:cors,auth,human,admin,authorizeAdmin,inAdminGroup`; `internal/server/reauth.go:fresh,requireRecentLogin,reauthChallenge`; `internal/server/attest.go:auditedAdmin,auditedAdminTarget,reached`; `internal/policy/host.go:CheckHumanIdentity,IsServiceAccount`.

Nhánh lỗi và luật an toàn:

- 403 `human`: token là service account (username `service-account-<azp>` khớp azp, `client_id` khớp) bị từ chối ở mọi route người dùng và admin, kể cả `revokeDevice`.
- 403 `chỉ dành cho admin` khi không ở `AdminGroup`; 403 `CA cấu hình sai: chưa đặt keycloak.admin_portal_client` (fail closed, chỉ báo sau khi đã qua kiểm nhóm); 403 `chức năng admin chỉ dùng được qua admin portal` khi azp là client khác (ví dụ CLI), ghi WARN.
- 403 mã `portal_token_overprivileged` khi token client portal thường có role `realm-management/manage-clients` trong khi đã cấu hình client elevated (ghi ERROR, từ chối mọi request admin).
- `fresh`: 401 mã `reauth_required` (kèm `max_age_seconds`, `elevated`) khi login quá `admin_reauth_max_age` (mặc định 5 phút) hoặc `auth_time` ở tương lai quá 30 giây, hoặc token chưa là client elevated; 403 mã `auth_time_missing` khi token không có `auth_time`. Chưa có thay đổi nào được ghi khi trả các mã này.
- `auditedAdmin` chỉ áp cho `attest`, `unattest`, `delete device` (target `device`) và `host-allow` POST/DELETE (target `host_allow`): 403 ở tầng middleware (chưa tới `reached`) cũng sinh audit `denied` với `reason=admin authorization failed`.
- CORS: không có `cors_origins` thì không thêm header nào. Origin không được phép: preflight 403, request thường đi tiếp mà không có header CORS. Origin hợp lệ: `Access-Control-Allow-Origin` đúng origin, không bao giờ `Allow-Credentials`, methods `GET, POST, PUT, DELETE`, `Max-Age` 600, expose `WWW-Authenticate`, `X-SSHTrust-*`.

### 3.4 Endpoint công khai: healthz, ca/user.pub, client-config

Ba endpoint không cần token để client và hạ tầng khám phá CA.

Endpoint: `GET /healthz` (public); `GET /v1/ca/user.pub` (public); `GET /v1/client-config` (public, rate limit 120/phút/IP, `?platform=desktop|ios`).

```mermaid
sequenceDiagram
participant C as Client CLI sshtrust
participant CA as CA server
participant DB as Registry (PostgreSQL)
C->>CA: GET /healthz
CA-->>C: 200 ok
C->>CA: GET /v1/ca/user.pub
CA-->>C: 200 khóa công khai User CA dạng authorized_keys
C->>CA: GET /v1/client-config
alt thiếu issuer hoặc client_id
CA-->>C: 404 chưa nối cấu hình
else
CA->>CA: rateLimited theo ipKey
CA->>CA: platform chọn client_id, ios dùng ios_client_id nếu có
alt expose_host_pattern bật
CA->>CA: hostPatternCache 5 giây
CA->>DB: ListHostAllow khi cache hết hạn
CA->>CA: host_allow hiệu lực rồi policy.hosts, lọc ký tự an toàn, trùng, dài tối đa 1024
end
CA->>CA: required_acr lấy từ policy, bỏ khi là none
CA-->>C: 200 issuer, client_id, host_pattern, required_acr
end
```

Mã nguồn: `internal/server/server.go:Handler,userCA`; `internal/server/clientconfig.go:clientConfig,hostPattern,hostPatternCache`.

Nhánh lỗi và luật an toàn:

- `/healthz` chỉ trả `ok`, không kiểm DB hay Vault (không phát hiện schema thiếu, xem "Chỗ mã khác tài liệu").
- `/v1/client-config`: 400 khi `platform` khác `desktop` hoặc `ios`; 429; 500 khi đọc DB lỗi. Phản hồi `Cache-Control: no-store`, `nosniff`. Danh sách quá 1024 ký tự thì bỏ hẳn `host_pattern` (WARN), không cắt. Mẫu chứa ký tự ngoài `[A-Za-z0-9.*?:-]` bị bỏ (WARN). Cache bị xóa ngay trên replica vừa thêm hoặc gỡ mẫu `host_allow`; replica khác trễ tối đa 5 giây.
- Không lộ secret; `host_pattern` có thể lộ tên host chính xác (xem chú thích trong mã). Không sinh audit.

### 3.5 KRL của User CA và Host CA

Phát danh sách thu hồi cho node và client: serial của chứng chỉ đã thu hồi còn hạn, dựng bằng `ssh-keygen -k`, cache ngắn.

Endpoint: `GET /v1/krl` (public); `GET /v1/krl/host` (public; 404 nếu không có Host CA). Cả hai rate limit 120/phút/IP, dùng chung một limiter.

```mermaid
sequenceDiagram
participant N as Node agent
participant CA as CA server
participant DB as Registry (PostgreSQL)
N->>CA: GET /v1/krl hoặc /v1/krl/host
CA->>CA: rateLimited krl theo ipKey
CA->>CA: host thì kiểm HostCAPublicKey khác rỗng
CA->>CA: krlCache.get vào semaphore một chỗ
alt cache còn trẻ dưới 5 giây
CA-->>N: 200 KRL từ cache
else lỗi cache dưới 2 giây
CA-->>N: 500 lỗi dùng chung
else cần dựng
CA->>DB: RevokedSerials hoặc RevokedHostSerials còn hạn
DB-->>CA: danh sách serial
CA->>CA: BuildKRL ghi spec, ssh-keygen -k -z version
CA->>CA: KRLVersion bằng unix giây, môi trường ssh-keygen tối thiểu
CA-->>N: 200 octet-stream, Cache-Control no-store
end
```

Mã nguồn: `internal/server/krl.go:krl,hostKRL,krlCache.get`; `internal/ca/krl.go:BuildKRL,KRLVersion,keygenEnv`; `internal/registry/postgres.go:RevokedSerials`.

Nhánh lỗi và luật an toàn:

- 404 `CA không có Host CA` khi Host CA rỗng; 429; 500 khi build hoặc DB lỗi (client đã ngắt thì không trả gì).
- Một lần dựng phục vụ mọi request trong 5 giây trên mỗi replica; build chạy tách khỏi request (timeout 30 giây), client hủy không làm hỏng build chung.
- Serial 0 bị bỏ qua khi dựng (ERROR log, R2-04). `ssh-keygen` chỉ được tìm ở `/usr/bin`, `/bin`, `/usr/local/bin` và chạy với môi trường rỗng (không lộ token Vault, DSN).
- `RevokedSerials` gồm cert `revoked` còn hạn cộng cert của thiết bị đã xóa (bia mộ `deleted_devices`) dù cờ chưa bật.
- `krl_version` tăng đơn điệu theo giây; node chấp nhận version bằng, từ chối nhỏ hơn.
- Không sinh audit.

### 3.6 Tải script cài node và binary

Phục vụ `install.sh` (đã nhúng URL CA, token URL và vân tay User CA) và các file phân phối.

Endpoint: `GET /install.sh` (public, 120/phút/IP); `GET /dl/{name}` (public; `SHA256SUMS` dùng ngân sách 120/phút, binary 10/phút/IP). Cả hai 404 khi `public_url` rỗng.

```mermaid
sequenceDiagram
participant SH as Script cài node
participant CA as CA server
SH->>CA: GET /install.sh
CA->>CA: NodeInstall.enabled kiểm public_url
CA->>CA: rateLimited install theo ipKey
CA->>CA: renderInstallScript thay CA_URL, TOKEN_URL, USER_CA_FP
CA-->>SH: 200 text/x-shellscript, no-store
SH->>CA: GET /dl/sshtrust-node-linux-amd64 hoặc arm64
CA->>CA: tên phải nằm trong danh sách distFiles
CA->>CA: rateLimited binary hoặc install
CA->>CA: os.OpenRoot node_dist_dir, mở file
CA-->>SH: 200 attachment, nosniff
SH->>CA: GET /dl/SHA256SUMS
CA-->>SH: 200 text/plain
```

Mã nguồn: `internal/server/nodeinstall.go:installScript,download,renderScript`.

Nhánh lỗi và luật an toàn:

- 404 khi tắt, tên file ngoài danh sách cố định (`sshtrust-node-linux-amd64`, `sshtrust-node-linux-arm64`, `SHA256SUMS`), thư mục dist không có, file không phải file thường. `os.OpenRoot` chặn thoát khỏi thư mục dist.
- 429 khi vượt giới hạn; 500 khi giá trị nhúng vào script không an toàn (`scriptSafe`: chỉ `[A-Za-z0-9:/._+=-]`).
- Script không chứa secret. Không sinh audit.

### 3.7 Phiên cài một lần GET /i/{token}

Đổi token một lần lấy script cài kèm client secret của node (đã niêm AES-GCM bằng chính token). Token 256-bit là credential duy nhất.

Endpoint: `GET /i/{token}` (public, rate limit 120/phút/IP, ngân sách `install`). Phương thức khác trả 405.

```mermaid
sequenceDiagram
participant SH as Script cài node
participant CA as CA server
participant DB as Registry (PostgreSQL)
SH->>CA: GET /i/token
CA->>CA: chỉ nhận GET, phiên chưa bật thì 404
CA->>CA: rateLimited install theo ipKey
CA->>CA: token phải khớp 43 ký tự base64url
CA->>CA: template phải có đủ 6 placeholder
CA->>DB: ConsumeInstallSession theo sha256 token, đánh dấu consumed và xóa ciphertext
DB-->>CA: phiên hoặc ErrNotFound
CA->>DB: GetServer của phiên
CA->>CA: node_client của server phải khớp phiên
CA->>CA: kiểm giá trị nhúng an toàn và policy.hosts không tin client mà không ghim sub
CA->>CA: openInstallSecret HKDF từ token, AES-GCM, AAD gồm id phiên, server, node_client
CA->>CA: renderSessionScript nhúng CLIENT_ID, SERVER, CLIENT_SECRET
CA->>DB: audit install_session.consume ok
CA-->>SH: 200 script cài, no-store
```

Mã nguồn: `internal/server/installsession.go:installSessionScript,openInstallSecret,installSecretKey`; `internal/registry/postgres_install.go:ConsumeInstallSession`.

Nhánh lỗi và luật an toàn:

- 404 chung `không tìm thấy phiên cài` cho: tắt tính năng, token sai định dạng, không có, đã dùng, hết hạn, phiên không có ciphertext, server đã xóa, `node_client` đã đổi. Không phân biệt các lý do với người ngoài.
- Từ lúc consume, phiên đã bị đốt: các lỗi sau (store lỗi 500, giá trị không nhúng an toàn 502, policy 502, ciphertext không mở được 500) đều ghi audit `install_session.consume` với `Result=error`, `detail.reason`, và client phải tạo phiên mới.
- 405 kèm `Allow: GET` cho mọi phương thức khác (kể cả HEAD), không chạm phiên.
- Phản hồi `no-store`, `Referrer-Policy: no-referrer`. Secret và token không bao giờ vào log hay audit.
- Một server chỉ có tối đa một phiên chưa dùng (chỉ mục duy nhất `install_sessions_live_uniq`).

### 3.8 Đăng ký thiết bị (enroll)

Người dùng đăng ký khóa ECDSA P-256 của thiết bị kèm proof-of-possession. Thiết bị mới ở trạng thái `pending` (hoặc `active` khi `auto_approve`, chỉ dev).

Endpoint: `POST /v1/devices` (human; rate limit 20/giờ/sub, kiểm trước khi đọc body).

```mermaid
sequenceDiagram
participant U as Người dùng
participant C as Client CLI sshtrust
participant CA as CA server
participant DB as Registry (PostgreSQL)
U->>C: sshtrust enroll
C->>CA: POST /v1/devices kèm khóa thiết bị, proof, attestation
CA->>CA: auth và human
CA->>CA: rateLimited enroll theo sub, trước khi đọc body
CA->>CA: giải mã JSON tối đa 1 MiB và validateEnrollText
CA->>CA: parseP256Key chỉ nhận ecdsa-sha2-nistp256, không nhận cert
CA->>CA: VerifyProof EnrollMessage, lệch giờ tối đa 2 phút
CA->>CA: kiểm platform và key_protection hợp lệ
CA->>CA: Attestation.Verify, mặc định NoAttestation trả false
alt attestation lỗi và require_attestation là enforce
CA->>DB: audit device.enroll denied
CA-->>C: 403 attestation failed
else
CA->>CA: status pending hoặc active nếu auto_approve, method none hoặc platform
CA->>DB: CreateDeviceLimited kiểm bia mộ và tối đa 5 thiết bị pending mỗi chủ
DB-->>CA: ok hoặc ErrExists, ErrDeviceDeleted, ErrTooManyPending
CA->>DB: audit device.enroll ok
CA-->>C: 201 DeviceResponse
end
```

Mã nguồn: `internal/server/server.go:enroll`; `internal/server/enrollvalidate.go:validateEnrollText`; `internal/server/keys.go:parseP256Key`; `internal/api/types.go:EnrollMessage,VerifyProof`; `internal/registry/postgres.go:CreateDeviceLimited`.

Nhánh lỗi và luật an toàn:

- 400: JSON sai, tên/os_version/serial vượt giới hạn hoặc ký tự cấm, khóa không phải P-256 hay là certificate, proof sai/hết hạn/không phải base64, platform lạ, `key_protection` không hợp lệ.
- 403 `attestation failed` (audit `device.enroll` denied) chỉ khi `require_attestation: enforce` và bộ xác minh trả lỗi. Hiện không có verifier thật (`NoAttestation`) nên `attested` luôn false: mọi thiết bị là khóa phần mềm.
- 409 `device already enrolled` (cùng khóa, `ErrExists`); 409 mã `device_deleted` (khóa thuộc thiết bị đã bị admin xóa, audit denied `device key retired`); 409 `bạn đã có 5 thiết bị đang chờ duyệt` (audit denied). Giới hạn pending serialise bằng advisory lock theo owner, không áp dụng khi `auto_approve`.
- Thiết bị mới không bao giờ là admin-attested; ID thiết bị = hex(SHA-256(khóa công khai))[:32].
- Proof enroll không ký `sub` (rủi ro L5 đã chấp nhận, xem `docs/vi/dev/keys.md` mục 10).
- Audit: `device.enroll`.

### 3.9 Liệt kê và thu hồi thiết bị của chính mình

Người dùng xem thiết bị của mình; chủ thiết bị hoặc admin thu hồi thiết bị (CLI `sshtrust unenroll`).

Endpoint: `GET /v1/devices` (human); `POST /v1/devices/{id}/revoke` (human; chủ thiết bị, hoặc admin qua admin portal).

```mermaid
sequenceDiagram
participant U as Người dùng
participant C as Client CLI sshtrust
participant CA as CA server
participant DB as Registry (PostgreSQL)
C->>CA: GET /v1/devices
CA->>DB: ListDevices theo sub
CA-->>C: 200 danh sách DeviceResponse
U->>C: sshtrust unenroll
C->>CA: POST /v1/devices/:id/revoke
CA->>CA: auth và human
CA->>DB: GetDevice
alt không phải chủ thiết bị
CA->>CA: phải trong AdminGroup và authorizeAdmin qua client portal
end
CA->>DB: SetDeviceStatus revoked
CA->>DB: RevokeCertsForDevice đánh dấu cert còn hạn
CA->>DB: audit device.revoke với by_admin
CA-->>C: 204
```

Mã nguồn: `internal/server/server.go:listDevices,revokeDevice`; `internal/registry/postgres.go:SetDeviceStatus,RevokeCertsForDevice`.

Nhánh lỗi và luật an toàn:

- 404 `device not found` cho mọi lỗi `GetDevice` (kể cả lỗi DB, không phân biệt); 403 `not your device` khi không phải chủ và không ở nhóm admin; 403 từ `authorizeAdmin` khi là admin nhưng token không phải client portal (token CLI của admin không thu hồi hộ người khác được).
- Thu hồi không cần đăng nhập lại và không có `auditedAdmin`. `SetDeviceStatus` ghi vô điều kiện, nên thu hồi thiết bị đã `revoked` hoặc `pending` đều được (idempotent); thu hồi không đi qua `TransitionDeviceStatus`.
- Hai bước DB (đổi trạng thái rồi đánh dấu cert) không nằm trong một giao dịch: lỗi ở bước hai trả 500 nhưng thiết bị đã `revoked` (không xin được cert mới).
- Audit: `device.revoke` (`detail.by_admin`).

### 3.10 Cấp chứng chỉ người dùng POST /v1/ssh/sign

Luồng trung tâm: kiểm proof-of-possession của khóa thiết bị, tính chính sách, ký (Vault hoặc local), ghi sổ cert, kiểm lại chạy đua (R2-02), audit rồi mới trả cert. Fail-closed: audit lỗi thì thu hồi cert.

Endpoint: `POST /v1/ssh/sign` (human; rate limit 30/phút/sub, kiểm trước khi đọc body, thân tối đa 64 KiB).

```mermaid
sequenceDiagram
participant C as Client CLI sshtrust
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant V as Vault
C->>CA: POST /v1/ssh/sign device_id, ssh_public_key, principals, proof
CA->>CA: auth, human, rateLimited sign theo sub
CA->>CA: validateRequestedPrincipals và parseP256Key cho khóa cần ký
CA->>DB: GetDevice, không có thì audit cert.deny và 403 unknown device
CA->>CA: VerifyProof SignMessage bằng khóa thiết bị, sai thì audit cert.deny
CA->>DB: AccessFor grant theo user, group, role, device, everyone
CA->>CA: DecideCert thực hiện policy, lỗi thì audit cert.deny và 403
CA->>V: IssueUser KeyID user@device, principals, TTL, extensions
V-->>CA: cert, verifyCert kiểm khớp yêu cầu
CA->>DB: RecordCert ghi issued_certs
CA->>DB: AccessForRecheck khóa FOR SHARE từng server rồi GetDeviceForRecheck
CA->>CA: recheckIssuance chạy lại DecideCert, so principals và TTL
alt quyền đổi trong lúc cấp
CA->>DB: RevokeSerial, audit cert.deny, trả 409
end
CA->>DB: audit cert.issue, lỗi thì RevokeSerial và 500
CA->>DB: TouchDevice
CA-->>C: 200 certificate, serial, principals, valid_until, user_ca, host_ca
```

Mã nguồn: `internal/server/server.go:sign,recheckIssuance`; `internal/policy/keybinding.go:DecideCert`; `internal/policy/policy.go:DecideAccess`; `internal/ca/ca.go:UserExtensions`; `internal/ca/vault.go:IssueUser,sign,verifyCert`; `internal/server/certaudit.go:certSourceDetail`; `internal/registry/postgres_access.go:AccessFor,AccessForRecheck`.

Nhánh lỗi và luật an toàn:

- 400: JSON sai, principals quá nhiều hoặc dài, `ssh_public_key` không phải P-256 hay là certificate, `device_id` dài hơn 64 ký tự.
- 403 `unknown device` (không có, hoặc đã bị xóa), 403 `proof: ...` (sai, lệch giờ quá 2 phút, có byte thừa), và các lỗi policy (xem 3.11): `device belongs to another user`, `device is not active`, `device attestation required`, `step-up MFA required for requested principals`, `user has no SSH principals`, `key must be a plain ecdsa-sha2-nistp256`. Tất cả ghi audit `cert.deny` (`denied`) kèm `device_status`, `key_protection`, `attested`, `acr`, `key_is_device_key`.
- 409 `quyền truy cập vừa thay đổi trong lúc cấp chứng chỉ`: cert vừa ghi bị `RevokeSerial` (vào KRL) và audit `cert.deny` với `reason=access changed during issuance`.
- 500: Vault từ chối token (`ErrVaultTokenRejected`, log ở mức Debug vì Vault issuer đã log ERROR tối đa 1 lần mỗi phút), Vault trả cert không khớp, `RecordCert` lỗi, recheck lỗi (cert vẫn bị `RevokeSerial` với context tách khỏi request), audit lỗi (cert bị thu hồi, không bao giờ rời CA).
- Kiểm lại đọc grant và thiết bị dưới khóa chia sẻ (R2-02): mọi thay đổi song song hoặc thấy được cert mới, hoặc commit sau và tự thu hồi cert đã ghi.
- Khóa cần ký khác khóa thiết bị thì bị xử như khóa phần mềm (M1). Cert có principal nhạy cảm không có `permit-agent-forwarding`. `KeyID` luôn là `<preferred_username>@<device-id>`.
- Audit: `cert.issue` (kèm `grant_ids`, `via`, `matched_*`, `hardware_backed`, `acr`) và `cert.deny`.

### 3.11 Chuỗi quyết định của policy khi cấp cert

Tóm tắt `DecideCert` rồi `DecideAccess`: từ grant và principal cũ, qua luật khóa phần cứng, prod và nhạy cảm (step-up), TTL, đến extension.

Endpoint: nội bộ của `POST /v1/ssh/sign` (`policy.Config.DecideCert`). Mọi thay đổi chính sách nằm ở `internal/policy`.

```mermaid
flowchart TD
A["DecideCert nhận user, thiết bị, khóa cần ký, principals yêu cầu, grants"] --> B{"Khóa là ecdsa-sha2-nistp256 thuần"}
B -->|"Không"| E1["ErrKeyType"]
B -->|"Có"| C{"Khóa cần ký là chính khóa thiết bị"}
C -->|"Không"| C2["Coi như key_protection software"]
C -->|"Có"| D
C2 --> D{"Thiết bị thuộc user này"}
D -->|"Không"| E2["ErrDeviceOwner"]
D -->|"Có"| F{"Thiết bị đang active"}
F -->|"Không"| E3["ErrDeviceInactive"]
F -->|"Có"| G{"enforce và chưa có attestation platform"}
G -->|"Có"| E4["ErrNotAttested"]
G -->|"Không"| H["Thiết bị hiệu lực: attested platform, hoặc admin khi admin_attestation bật"]
H --> I["Ứng viên 1: principal cũ từ nhóm dưới group_prefix và claim ssh_principals, root nhạy cảm và cần phần cứng"]
I --> J["Ứng viên 2: grant hợp lệ: khớp chủ thể, chưa hết hạn, mục tiêu phủ server, account có trên server"]
J --> K{"Grant everyone cho principal nhạy cảm"}
K -->|"Có"| K2["Bỏ grant này"]
K -->|"Không"| L
K2 --> L["Gộp theo principal server:account, chọn via, hạn là hạn muộn nhất"]
L --> M{"Khóa phần cứng: attested, key_protection khác software, đúng khóa thiết bị"}
M -->|"Không"| N["Loại principal cần phần cứng: server prod và software_key_denied"]
M -->|"Có"| O
N --> O["Giao với principals yêu cầu nếu có"]
O --> P{"Còn principal nào"}
P -->|"Không"| E5["ErrNoPrincipals"]
P -->|"Có"| Q["TTL = default_ttl, giảm theo hạn grant sớm nhất trong số principal được cấp"]
Q --> R{"Có principal nhạy cảm: prod, root, policy.sensitive"}
R -->|"Có"| S{"required_acr là none hoặc acr của token khớp"}
S -->|"Không"| E6["ErrStepUp"]
S -->|"Có"| T["TTL = min TTL, sensitive_ttl"]
R -->|"Không"| U
T --> U{"Khóa phần mềm"}
U -->|"Có"| V["TTL = min TTL, software_key_ttl"]
U -->|"Không"| W
V --> W{"TTL lớn hơn 0"}
W -->|"Không"| E5
W -->|"Có"| X{"Có principal nhạy cảm"}
X -->|"Có"| Y["Extension: permit-pty và permit-port-forwarding, bỏ permit-agent-forwarding"]
X -->|"Không"| Z["Extension: permit-pty, permit-agent-forwarding, permit-port-forwarding"]
```

Mã nguồn: `internal/policy/keybinding.go:DecideCert,CheckKeyType,KeyIsDeviceKey`; `internal/policy/policy.go:DecideAccess,HardwareBacked,principalsFor`; `internal/policy/access.go:ServerAccessOn,EveryoneAllowed,ServerSensitive,ServerHardwareKeyRequired`; `internal/ca/ca.go:UserExtensions`.

Nhánh lỗi và luật an toàn:

- Nhạy cảm (`ServerSensitive`): server `env=prod`, account `root` ở mọi server, hoặc khớp glob `policy.sensitive`. Cần phần cứng (`ServerHardwareKeyRequired`): server `prod` hoặc khớp `policy.software_key_denied`. Tag tên `prod` không làm server thành prod.
- Principal cũ phải khớp `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; tên chứa `:` bị bỏ để nhóm Keycloak không giả principal `server:account`.
- Grant thiết bị chỉ khớp đúng thiết bị đó, và chỉ khi thiết bị thuộc chính user và đang `active`.
- Hết hạn grant được tính tại thời điểm quyết định (`now`) và giữ nguyên khi kiểm lại; TTL không bao giờ vượt hạn grant của principal được cấp.
- `required_acr` rỗng không tắt step-up (fail closed); chỉ giá trị tường minh `none` tắt (cấu hình dev, có cảnh báo).
- Cert có bất kỳ principal nhạy cảm nào mất `permit-agent-forwarding` (docs/vi/dev/keys.md 3.4).
- Với `enforce`, attestation admin không thay thế attestation platform; cấu hình `enforce` cùng `admin_attestation: true` bị từ chối lúc khởi động.
- Đổi hành vi ở bất kỳ nhánh nào phải có test trong `internal/policy`.

### 3.12 Cấp host certificate POST /v1/hosts/sign

Node xin chứng chỉ host cho khóa host của mình. Ba điều kiện độc lập: token service account hợp lệ, proof sở hữu khóa host, và quyền với từng hostname (registry hoặc `policy.hosts`). Có kiểm lại chạy đua R3-02 và mốc xoay secret.

Endpoint: `POST /v1/hosts/sign` (node: service account của client node; rate limit 10/phút/sub; thân tối đa 64 KiB).

```mermaid
sequenceDiagram
participant N as Node agent
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant V as Vault
N->>CA: POST /v1/hosts/sign host_public_key, hostnames, proof
CA->>CA: auth, rateLimited hostSign theo sub
CA->>CA: IsServiceAccount, người dùng thì audit host_cert.deny và 403
CA->>CA: parse khóa host, bắt buộc ecdsa-sha2-nistp256, tối đa 16 hostnames
CA->>CA: VerifyProof HostSignMessage bằng khóa host
CA->>DB: ListServers và effectiveHostAllow đọc mẫu admin mỗi request
CA->>CA: DecideHostIn theo registry rồi policy.hosts, kiểm sub ghim và mốc xoay secret
CA->>V: IssueHost hostnames đã chuẩn hóa, TTL host_ttl
V-->>CA: cert, verifyCert
CA->>DB: RecordHostCert
CA->>DB: GetServerForRecheck FOR SHARE từng server liên quan
CA->>CA: recheckHostSign so hostname, node_client, quyền sở hữu, mốc xoay
alt server đổi trong lúc cấp
CA->>DB: RevokeHostSerial, audit host_cert.deny, 409
end
CA->>DB: audit host_cert.issue, lỗi thì RevokeHostSerial và 500
CA-->>N: 200 certificate, serial, hostnames, valid_until
```

Mã nguồn: `internal/server/server.go:hostSign,recheckHostSign,hostIssueDetail`; `internal/policy/host.go:DecideHostIn,decideServer,decideStatic,IsServiceAccount,NodeTokenPredatesRotation`; `internal/ca/vault.go:IssueHost`; `internal/registry/postgres_access.go:GetServerForRecheck`.

Nhánh lỗi và luật an toàn:

- 400: JSON hỏng, `host_public_key` không parse được hoặc không phải P-256.
- 403 (audit `host_cert.deny`, `detail.reason`, `node_client`, `source`, `subject_pinned`): token người dùng (`ErrNotNodeIdentity`); quá 16 hostnames; proof sai; node không có server và không có rule (`ErrUnknownNode`); `host_allow` trống (`ErrHostAllowOff`); hostname server ngoài `host_allow`; hostname trùng server khác có node riêng hoặc nằm trong rule `policy.hosts` của client khác (`ErrServerHostShared`); hostname xin khác hostname của server (đường registry chỉ cấp đúng một hostname); sub không khớp mục ghim (`ErrNodeSubject`); token cấp trước mốc xoay + 60 giây hoặc không có `iat` (`ErrNodeTokenRotated`).
- 409: cấu hình server đổi trong lúc cấp, cert vừa ghi bị `RevokeHostSerial` (vào KRL Host CA).
- 500: không đọc được `host_allow` (fail closed), Vault lỗi, audit lỗi (cert bị thu hồi), recheck lỗi (cũng thu hồi).
- Proof of possession không chứng minh quyền sở hữu hostname; rào chắn duy nhất là phạm vi hostname của từng client node (một client mỗi node).
- Audit: `host_cert.issue`, `host_cert.deny`.

### 3.13 Danh sách server của tôi GET /v1/servers

Người dùng xem các principal mình đang có theo grant (không cần chứng chỉ), tùy chọn lọc theo thiết bị để tính cả grant thiết bị.

Endpoint: `GET /v1/servers` (human; `?q=` tối đa `MaxQueryLen`, `?device_id=` phải là thiết bị của chính mình).

```mermaid
sequenceDiagram
participant U as Người dùng
participant C as Client CLI sshtrust
participant CA as CA server
participant DB as Registry (PostgreSQL)
U->>C: sshtrust servers
C->>CA: GET /v1/servers với q và device_id tùy chọn
CA->>CA: auth và human, kiểm q
opt có device_id
CA->>DB: GetDevice, phải thuộc chính user
end
CA->>DB: AccessFor theo user, group, role, device, everyone
DB-->>CA: grants kèm server
CA->>CA: ServerAccessOn tính via, hạn, nhạy cảm, cần phần cứng
CA->>CA: lọc theo q trên name, hostname, description
CA-->>C: 200 danh sách server kèm accounts
```

Mã nguồn: `internal/server/access.go:myServers,accessOf`; `internal/policy/access.go:ServerAccessOn`.

Nhánh lỗi và luật an toàn:

- 400 khi `q` quá dài hoặc ký tự lạ; 404 `không tìm thấy thiết bị` khi `device_id` sai định dạng, không tồn tại hoặc của người khác (không phân biệt); 500 khi lỗi DB.
- Chỉ hiển thị, không thay đổi dữ liệu và không sinh audit. Cert thật vẫn do `DecideCert` quyết định.

### 3.14 Node lấy danh sách principal GET /v1/node/principals

Node đồng bộ `AuthorizedPrincipalsFile`: các principal `<server>:<account>` của server gắn với client của nó.

Endpoint: `GET /v1/node/principals` (node: service account; không có rate limit riêng).

```mermaid
sequenceDiagram
participant N as Node agent
participant CA as CA server
participant DB as Registry (PostgreSQL)
N->>CA: GET /v1/node/principals Bearer token client credentials
CA->>CA: auth
CA->>CA: CheckNodeIdentity phải là service account, sub khớp mục policy.hosts nếu có
CA->>DB: ListServers
loop mỗi server
CA->>CA: NodeOwnsServer node_client bằng azp và sub khớp mục ghim
CA->>CA: NodeTokenPredatesRotation thì 403
CA->>CA: chuẩn hóa hostname, accounts thành principal
end
CA-->>N: 200 servers với accounts và principals
```

Mã nguồn: `internal/server/access.go:nodePrincipals`; `internal/policy/access.go:CheckNodeIdentity`; `internal/policy/host.go:NodeOwnsServer,NodeTokenPredatesRotation`.

Nhánh lỗi và luật an toàn:

- 403 khi không phải service account của node, sub không khớp mục ghim, hoặc token cấp trước mốc xoay secret (`token cấp trước khi xoay secret`, WARN). Node không có server nào trả danh sách rỗng, không lỗi.
- Server có `node_client_sub` đã ghim chỉ được phục vụ cho token có đúng sub đó.
- Không sinh audit.

### 3.15 Node báo sự kiện đăng nhập POST /v1/node/events

Node gửi lô sự kiện `login` và `login_failed`. CA không tin lời node: đối chiếu serial, key_id, vân tay CA, thời hạn và principal với `issued_certs` rồi đánh dấu `verified`.

Endpoint: `POST /v1/node/events` (node: service account; thân tối đa 256 KiB, tối đa 200 sự kiện; ngân sách theo client node: login 600/phút và 20 000/giờ, login_failed 120/phút và 2000/giờ).

```mermaid
sequenceDiagram
participant S as Server SSH (sshd)
participant N as Node agent
participant CA as CA server
participant DB as Registry (PostgreSQL)
S->>N: log đăng nhập thành công hoặc thất bại
N->>CA: POST /v1/node/events lô sự kiện
CA->>CA: auth, CheckNodeIdentity
CA->>DB: ListServers lấy server của node, từ chối token cũ sau xoay secret
CA->>CA: giải mã chặt, tối đa 200 sự kiện
loop mỗi sự kiện
CA->>CA: kiểm kind, at không xa tương lai quá 5 phút, retention, server, account, IP, độ dài
CA->>CA: kiểm ngân sách theo client và loại sự kiện
CA->>DB: GetCert theo serial và đối chiếu key_id, CA fingerprint, hạn, principal
CA->>DB: AppendAudit khóa idem sha256 nên gửi lại không nhân đôi
end
CA-->>N: 200 accepted, duplicates, dropped, rejected
```

Mã nguồn: `internal/server/audit.go:nodeEvents,nodeEventKey,splitKeyID`; `internal/registry/postgres_audit.go:AppendAudit`.

Nhánh lỗi và luật an toàn:

- 403 không phải node, hoặc node chưa gán server nào (`node chưa được gán cho server nào`), hoặc token cấp trước mốc xoay; 400 JSON không hợp lệ/quá lớn/trường lạ hoặc quá 200 sự kiện.
- Từng sự kiện bị từ chối ghi vào `rejected` (index, lỗi) và lô vẫn tiếp tục: kind lạ, thiếu `at`, `at` xa tương lai, server không thuộc node, node phục vụ nhiều server mà thiếu `server`, account/IP/key_id/serial sai.
- Quá retention hoặc hết ngân sách thì tính vào `dropped` (WARN một lần mỗi loại); sự kiện trùng khóa idempotent tính vào `duplicates` và không tốn ngân sách.
- `verified=true` chỉ khi cert tồn tại, `key_id` khớp, vân tay CA khớp User CA, thời điểm nằm trong hiệu lực và principal khớp (riêng `login_failed` không cần principal khớp). Sự kiện không verified chỉ lưu `claimed_user`, `claimed_device`, không bao giờ hiện cho người dùng thường.
- 500 khi ghi audit lỗi (fail-closed: node giữ lô và gửi lại). Ngân sách `login_failed` tách riêng để kẻ trình cert giả không làm cạn ngân sách login thật.
- Audit: `ssh.login` (ok), `ssh.login_failed` (denied), nguồn `node:<client>`.

### 3.16 Nhật ký của tôi GET /v1/audit/me

Người dùng xem các sự kiện liên quan đến mình, chỉ vài loại cho phép.

Endpoint: `GET /v1/audit/me` (human; tham số `action`, `server`, `account`, `device_id`, `serial`, `result`, `from`, `to`, `limit`, `cursor`).

```mermaid
sequenceDiagram
participant U as Người dùng
participant C as Client CLI sshtrust
participant CA as CA server
participant DB as Registry (PostgreSQL)
U->>C: sshtrust audit
C->>CA: GET /v1/audit/me
CA->>CA: auth và human
CA->>CA: parseAuditFilter chỉ nhận tham số cho phép
CA->>CA: action chỉ trong enroll, approve, revoke, cert.issue, cert.deny, ssh.login, ssh.login_failed
CA->>CA: ép UserSub bằng sub của token
CA->>DB: QueryAudit trang limit cộng một
DB-->>CA: sự kiện
CA->>CA: lọc lại UserSub, bỏ sự kiện node chưa verified, ẩn actor khi do admin
CA-->>C: 200 events và next_cursor
```

Mã nguồn: `internal/server/audit.go:myAudit,parseAuditFilter,userMayQueryAction,queryPage`.

Nhánh lỗi và luật an toàn:

- 400 cho tham số lạ, `action` ngoài danh sách cho người dùng, `limit` ngoài `1..AuditMaxLimit`, `cursor` hỏng, `from` không trước `to`, thời gian không RFC3339.
- Không thể xem sự kiện của người khác (`UserSub` do server ép). Sự kiện node `verified=false` không bao giờ lộ; với sự kiện do admin thao tác, `actor` và `remote_addr` bị xóa.
- Không sinh audit.

### 3.17 Admin duyệt thiết bị

Chuyển thiết bị từ `pending` sang `active` một cách nguyên tử; thiết bị đã thu hồi không bao giờ được kích hoạt lại.

Endpoint: `POST /v1/admin/devices/{id}/approve` (admin + fresh, thao tác `device.approve`).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: POST /v1/admin/devices/:id/approve
CA->>CA: auth, admin, fresh device.approve
CA->>DB: GetDevice
CA->>DB: TransitionDeviceStatus pending thành active có điều kiện
alt không còn pending
CA-->>ADM: 409 chỉ duyệt được thiết bị đang chờ
end
CA->>DB: ListGrants của thiết bị để tóm tắt quyền sẽ có hiệu lực
CA->>DB: audit device.approve kèm device_grants và principals
CA-->>ADM: 204
```

Mã nguồn: `internal/server/server.go:approveDevice,deviceGrantSummary`; `internal/registry/postgres.go:TransitionDeviceStatus`.

Nhánh lỗi và luật an toàn:

- 404 `device not found` (kể cả lỗi đọc); 409 khi thiết bị đã `active` hoặc `revoked` (thông điệp nêu trạng thái hiện tại), nên một lệnh duyệt trễ hoặc song song không bao giờ lật được thu hồi.
- Lỗi tra cứu grant thiết bị không biến duyệt thành lỗi, chỉ ghi `device_grants_error` vào audit.
- Admin có thể duyệt thiết bị của chính mình (R5-02, rủi ro đã chấp nhận ghi trong `docs/vi/dev/keys.md` mục 10): không có tách nhiệm vụ như attest hay xóa.
- Audit: `device.approve` (`previous_status`, `device_grants`, `device_grant_principals`, `device_grant_principals_truncated`). Không có `auditedAdmin`, nên 403 do chuỗi admin không sinh audit.

### 3.18 Admin xác nhận phần cứng và gỡ xác nhận (attest và unattest)

Khi chưa có verifier attestation thật, admin vouch cho một thiết bị là khóa phần cứng. Mặc định tắt; gỡ xác nhận thu hồi mọi cert còn hạn.

Endpoint: `POST /v1/admin/devices/{id}/attest` (admin + fresh, `auditedAdmin`); `DELETE /v1/admin/devices/{id}/attest` (admin, không cần fresh, `auditedAdmin`).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: POST /v1/admin/devices/:id/attest kèm note
CA->>CA: auth, admin, fresh device.attest, reached
alt admin_attestation tắt
CA->>DB: audit device.attest denied
CA-->>ADM: 403 admin_attestation_disabled
end
CA->>CA: decodeStrict và validateAttestNote 10 đến 500 ký tự
CA->>DB: GetDevice
CA->>DB: AdminAttestDevice UPDATE có điều kiện active, khóa phần cứng, không phải platform, không phải của chính admin
DB-->>CA: thiết bị hoặc ErrSelfAttest, ErrWrongStatus, ErrSoftwareKey, ErrPlatformAttested
CA->>DB: audit device.attest kèm note và phương thức trước
CA-->>ADM: 200 DeviceResponse
ADM->>CA: DELETE /v1/admin/devices/:id/attest
CA->>DB: AdminUnattestDevice cùng giao dịch thu hồi cert còn hạn
CA->>DB: audit device.unattest kèm revoked_certs
CA-->>ADM: 200 DeviceResponse
```

Mã nguồn: `internal/server/attest.go:attestDevice,unattestDevice,validateAttestNote,attestEvent`; `internal/registry/postgres_attest.go:AdminAttestDevice,AdminUnattestDevice`.

Nhánh lỗi và luật an toàn:

- Attest (mọi lỗi ghi audit `device.attest` `denied`): 403 `admin_attestation_disabled`; 400 body/ghi chú sai (một dòng, không ký tự điều khiển hay ẩn, tối thiểu 10 chữ hoặc số); 404; 403 `self_attest` (admin không xác nhận thiết bị của chính mình); 409 `device_not_active`, `software_key`, `platform_attested`.
- Unattest: 404; 409 `not_admin_attested` (audit `device.unattest` `denied`). Không cần đăng nhập gần đây vì chỉ rút quyền.
- Khi cờ `admin_attestation` tắt, policy bỏ qua mọi xác nhận admin đã có; lúc khởi động cờ tắt thì `RevokeAdminAttestedCerts` thu hồi cert còn hạn của các thiết bị đó.
- Chạy song song với `ssh/sign` an toàn nhờ `GetDeviceForRecheck` (R2-02). Admin khác attest lại sẽ thay xác nhận cũ.
- `attested` lưu chỉ nghĩa platform; xác nhận admin chỉ ghi `attestation_method=admin`, nên CA cũ khi rollback vẫn coi là khóa phần mềm.
- Audit: `device.attest`, `device.unattest`, `device.attest_revoked_policy` (khởi động).

### 3.19 Admin xóa hẳn thiết bị

Xóa bản ghi thiết bị kèm bia mộ để khóa đó không enroll lại được; cert còn hạn vào KRL.

Endpoint: `DELETE /v1/admin/devices/{id}` (admin + fresh, `auditedAdmin`).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: DELETE /v1/admin/devices/:id
CA->>CA: auth, admin, fresh device.delete, reached
CA->>DB: GetDevice
CA->>DB: DeleteDevice giao dịch khóa theo ID rồi FOR UPDATE
DB->>DB: từ chối nếu chủ thiết bị là chính admin
DB->>DB: đánh dấu revoked cho cert còn hạn
DB->>DB: xóa grant subject_type device của thiết bị
DB->>DB: xóa thiết bị và ghi bia mộ deleted_devices
DB->>DB: ghi audit device.delete trong cùng giao dịch
DB-->>CA: kết quả
CA->>DB: RevokeCertsForDevice quét lần hai sau commit
CA-->>ADM: 204
```

Mã nguồn: `internal/server/devicedelete.go:adminDeleteDevice,deviceDeleteEvent`; `internal/registry/postgres_delete.go:DeleteDevice,checkNotDeletedTx`.

Nhánh lỗi và luật an toàn:

- 404 (kể cả gọi lại sau khi đã xóa); 403 mã `self_delete`; lỗi khác 500 kèm audit `device.delete` `error`. Từ chối ghi audit `denied`.
- Audit nằm trong cùng giao dịch: không có audit thì không xóa. `issued_certs` không bị xóa (không còn khóa ngoại sau migration 0011) nên serial ở lại KRL tới khi hết hạn; `RevokedSerials` còn tính cả cert của thiết bị đã xóa chưa kịp bật cờ.
- Lỗi quét sau commit chỉ log (cert vẫn bị coi là thu hồi nhờ bia mộ).
- Enroll lại cùng khóa nhận 409 `device_deleted`.
- Audit: `device.delete`.

### 3.20 Vòng đời thiết bị

Trạng thái lưu trong `devices.status` (`pending`, `active`, `revoked`); `deleted` là bản ghi bia mộ ở bảng riêng; `attestation_method` (`none`, `platform`, `admin`) là trục độc lập.

Endpoint: tổng hợp các luồng 3.8, 3.9, 3.17, 3.18, 3.19, 3.21.

```mermaid
stateDiagram-v2
state "Chờ duyệt (pending)" as pending
state "Đang hoạt động (active)" as active
state "Đã thu hồi (revoked)" as revoked
state "Đã xóa (bia mộ deleted_devices)" as deleted
[*] --> pending: enroll
[*] --> active: enroll khi auto_approve chỉ dev
pending --> active: admin approve
pending --> revoked: chủ hoặc admin revoke
active --> revoked: chủ hoặc admin revoke, user.revoke
pending --> deleted: admin delete
active --> deleted: admin delete
revoked --> deleted: admin delete
deleted --> [*]
```

```mermaid
stateDiagram-v2
state "Chưa xác nhận (none)" as none
state "Platform (verifier thật, chưa có)" as platform
state "Admin xác nhận (admin)" as adminatt
[*] --> none: enroll mặc định
[*] --> platform: enroll khi verifier xác nhận
none --> adminatt: attest khi active, khóa phần cứng, không phải của admin
adminatt --> adminatt: admin khác attest lại
adminatt --> none: unattest và thu hồi cert
platform --> platform: attest bị từ chối
```

Mã nguồn: `internal/registry/registry.go:DeviceStatus`; `internal/server/server.go:enroll,approveDevice,revokeDevice,revokeUser`; `internal/server/attest.go`; `internal/server/devicedelete.go`.

Nhánh lỗi và luật an toàn:

- `revoked` là trạng thái cuối trừ khi xóa: `TransitionDeviceStatus` chỉ cho `pending` sang `active`; `SetDeviceStatus` chỉ được dùng để ghi `revoked`.
- Chỉ thiết bị `active` mới xin được cert (`ErrDeviceInactive`). Thu hồi luôn kèm đánh dấu cert của thiết bị là `revoked`.
- Tombstone chặn enroll lại đúng khóa đó vĩnh viễn (kể cả người dùng khác); khóa mới là thiết bị mới.
- Xác nhận admin không bao giờ chuyển theo khóa khác hay thiết bị khác; ràng buộc CHECK ở DB: admin-attested cần `attested_by` khác chủ, khóa không phải software, ghi chú 10 đến 500 ký tự.
- Không có luồng nào đưa `revoked` về `active`.

### 3.21 Thu hồi toàn bộ thiết bị và cert của một người dùng

Cắt quyền hàng loạt (ví dụ người dùng bị vô hiệu hóa). Không có listener Keycloak đi kèm; phải gọi bằng token admin portal.

Endpoint: `POST /v1/admin/users/{sub}/revoke` (admin, không cần fresh, không `auditedAdmin`).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: POST /v1/admin/users/:sub/revoke
CA->>CA: auth, admin
CA->>DB: ListDevices theo sub
loop mỗi thiết bị
CA->>DB: SetDeviceStatus revoked
end
CA->>DB: RevokeCertsForOwner luôn chạy dù có thiết bị lỗi
alt có lỗi bất kỳ
CA->>DB: audit user.revoke result error
CA-->>ADM: 500
else
CA->>DB: audit user.revoke
CA-->>ADM: 204
end
```

Mã nguồn: `internal/server/server.go:revokeUser`; `internal/registry/postgres.go:RevokeCertsForOwner`.

Nhánh lỗi và luật an toàn:

- Lỗi `SetDeviceStatus` trên một thiết bị không dừng vòng lặp và không chặn thu hồi cert (cắt quyền bằng mọi cách trước khi báo lỗi); `ErrNotFound` (thiết bị vừa bị xóa) được bỏ qua.
- 500 khi có thiết bị chưa thu hồi được hoặc thu hồi cert lỗi; audit `result=error` kèm `failed_devices` và `certs_revoked` để admin thử lại. `sub` không có thiết bị nào vẫn trả 204 (vẫn gọi `RevokeCertsForOwner`).
- Không áp `fresh` vì chỉ rút quyền. Audit: `user.revoke`.

### 3.22 Admin đọc dữ liệu: thiết bị, người dùng, quyền của user, tính năng, chứng chỉ

Các endpoint đọc phục vụ admin portal.

Endpoint: `GET /v1/admin/devices` (`?status`, `?owner`, `?limit`); `GET /v1/admin/users`; `GET /v1/admin/users/{username}/access`; `GET /v1/admin/features`; `GET /v1/admin/certs` (`?user`, `?server`, `?active`, `limit`, `cursor`). Tất cả: admin, không fresh.

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: GET /v1/admin/devices và /v1/admin/users
CA->>CA: auth và admin, kiểm status, owner, limit tối đa 1000
CA->>DB: ListDevicesFiltered, ListDeviceOwners lấy limit cộng một
CA-->>ADM: 200 và X-SSHTrust-Truncated nếu còn nữa
ADM->>CA: GET /v1/admin/users/:username/access
CA->>DB: ListDevices, ListGrants user và device, ListServers
CA->>DB: LiveCertsForOwner cho từng sub
CA-->>ADM: 200 grant đã trải theo server, cert còn hạn
ADM->>CA: GET /v1/admin/features
CA->>DB: ListHostAllow
CA-->>ADM: 200 cờ tính năng và host_allow hiệu lực
ADM->>CA: GET /v1/admin/certs
CA->>DB: ListCerts lọc, phân trang theo created_at và serial
CA-->>ADM: 200 CertPage
```

Mã nguồn: `internal/server/access.go:adminListDevices,adminListUsers,adminUserAccess`; `internal/server/nodeclient.go:adminFeatures`; `internal/server/audit.go:adminCerts`.

Nhánh lỗi và luật an toàn:

- 400 cho `status` ngoài `pending|active|revoked`, tham số lạ, `username` sai định dạng, `limit` ngoài khoảng, `active` khác `true|false`; 500 khi DB lỗi.
- `adminDeviceResponse` thêm `owner_*`, `attestation_note`, `serial`, `device_fingerprint` (chủ thiết bị không thấy ghi chú).
- `access` chỉ trải grant `user` và `device` của người đó; grant `group`, `role`, `everyone` không hiện ở đây. Không sinh audit.

### 3.23 Tra cứu thư mục người dùng Keycloak

Gợi ý người dùng khi tạo grant, dùng đúng token của admin để gọi Keycloak Admin API.

Endpoint: `GET /v1/admin/directory/users?q=&limit=` (admin; rate limit 60/phút/sub). Cần `keycloak.admin_api`, nếu không 409.

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant KC as Keycloak
ADM->>CA: GET /v1/admin/directory/users q và limit
CA->>CA: auth và admin
alt chưa bật admin_api
CA-->>ADM: 409 chưa bật thư mục người dùng
end
CA->>CA: kiểm q 2 đến 64 byte, ký tự cho phép, limit tối đa 20
CA->>CA: rateLimited directory theo sub
CA->>KC: SearchUsers bằng token của chính admin, timeout 10 giây
KC-->>CA: danh sách người dùng
CA->>CA: bỏ người bị khóa hoặc username không hợp lệ, sắp xếp, loại trùng
CA-->>ADM: 200 username, display_name, email
```

Mã nguồn: `internal/server/directory.go:adminDirectoryUsers,checkGrantUser`; `internal/keycloakadmin/users.go`.

Nhánh lỗi và luật an toàn:

- 409 khi tính năng tắt; 400 cho `q`/`limit` sai (kiểm trước rate limit); 429; Keycloak trả 403 thì CA trả 403 mã `keycloak_forbidden` (admin thiếu `realm-management/view-users`); Keycloak từ chối token thì 502; lỗi khác 502.
- Phản hồi `Cache-Control: no-store` (dữ liệu cá nhân). CA không dùng service account riêng: quyền Keycloak của admin quyết định kết quả.
- Không sinh audit.

### 3.24 Tra cứu audit của admin (JSON và CSV)

Truy vấn sự kiện của toàn hệ thống; xuất CSV có chống công thức Excel và phân trang tự động.

Endpoint: `GET /v1/admin/audit` (admin, không fresh; `user`, `actor`, `action` (lặp, tối đa 20, hỗ trợ tiền tố `grant.`), `server`, `account`, `device_id`, `serial`, `result`, `source`, `from`, `to`, `limit`, `cursor`, `format=json|csv`).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: GET /v1/admin/audit với bộ lọc
CA->>CA: auth, admin, parseAuditFilter
alt format là csv
CA->>DB: AuditCursorAt ghim đỉnh để export nhất quán
CA->>DB: AuditCursorAt tìm điểm dừng AuditCSVMaxRows
CA-->>ADM: 200 text/csv, header X-SSHTrust-Truncated và Next-Cursor nếu bị cắt
loop từng trang AuditMaxLimit
CA->>DB: QueryAudit
CA-->>ADM: ghi dòng, ký tự đầu =+-@ được thêm dấu nháy
end
else JSON
CA->>DB: QueryAudit limit cộng một
CA-->>ADM: 200 events và next_cursor
end
```

Mã nguồn: `internal/server/audit.go:adminAudit,adminAuditCSV,csvRow,csvSafe,parseAuditFilter`.

Nhánh lỗi và luật an toàn:

- 400: tham số lạ, `action` sai mẫu, quá 20 `action`, `result` ngoài `ok|denied|error`, `serial` không phải số 64-bit, thời gian sai, `limit` ngoài khoảng, `cursor` hỏng, `format` sai.
- CSV đã gửi header 200 thì lỗi giữa chừng chỉ thêm dòng `# lỗi: xuất CSV bị dừng giữa chừng` và dừng.
- Chi tiết sự kiện bị cắt ở 8 KiB (`capDetail`: `truncated=true`, `size`, `keys`). Không sinh audit.

### 3.25 Tạo server (kèm tạo client Keycloak cho node)

Đăng ký server vào registry; tùy chọn CA tự tạo Keycloak client cho node, ghim `sub` của service account và trả secret đúng một lần.

Endpoint: `POST /v1/admin/servers` (admin; `fresh` có điều kiện: `provision_node_client` cần `server.create.provision_node_client`; gắn `node_client` có sẵn khi `host_allow` khác rỗng cần `server.create.node_client`).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant KC as Keycloak
ADM->>CA: POST /v1/admin/servers
CA->>CA: auth, admin, decodeStrict, serverFromRequest
CA->>CA: checkProvisionRequest, checkHostAllow, checkHostnameFree
CA->>CA: requireRecentLogin nếu tạo client hoặc gắn node_client
CA->>DB: CreateServer
opt provision_node_client
CA->>KC: CreateNodeClient bằng token của admin
KC-->>CA: client secret
CA->>KC: ServiceAccountSubject
CA->>DB: PinNodeClientSub ghim sub của service account
alt bước nào lỗi
CA->>KC: DeleteNodeClient dọn client
CA->>DB: DeleteServer hoàn tác, audit server.create error
CA-->>ADM: 409 hoặc 502 kèm lý do
end
end
CA->>DB: audit server.create
CA-->>ADM: 201 server và node_client_secret nếu có, no-store
```

Mã nguồn: `internal/server/access.go:adminCreateServer,checkHostAllow,checkHostnameFree`; `internal/server/nodeclient.go:provisionNodeClient,checkProvisionRequest`; `internal/server/validate.go:serverFromRequest`; `internal/keycloakadmin/keycloakadmin.go:CreateNodeClient`.

Nhánh lỗi và luật an toàn:

- 400: JSON, tên server, hostname/address, port, env, accounts (tối đa, trùng, định dạng), `node_client` sai; `provision_node_client` khi admin_api tắt hoặc thiếu `node_client`; client trùng rule `policy.hosts` không ghim subject (`CheckProvisionableNodeClient`); hostname ngoài `host_allow` khi có `node_client`.
- 409: trùng tên, `node_client` đã gắn server khác, hostname trùng server khác khi một bên có node, Keycloak đã có client trùng tên (CA không dùng lại client có sẵn), server bị xóa hoặc đổi giữa chừng.
- 401 `reauth_required` / 403 `auth_time_missing` nếu thiếu đăng nhập gần đây; 403 `keycloak_forbidden` nếu admin thiếu `manage-clients`; 502 khi Keycloak lỗi khác, thông điệp báo client có thể còn sót (`ErrOrphanedClient`).
- Rollback best-effort: ghi audit `server.create` `result=error` (`rollback_failed`, `orphaned_client` nếu có).
- Audit: `server.create`.

### 3.26 Sửa server

Cập nhật hostname, port, env, accounts, node_client; thu hồi cert bị ảnh hưởng trong cùng giao dịch.

Endpoint: `PUT /v1/admin/servers/{id}` (admin; fresh có điều kiện: đổi `node_client`, đổi `env`, thêm account mới, đổi hostname khi có node_client và host_allow khác rỗng).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant KC as Keycloak
ADM->>CA: PUT /v1/admin/servers/:id
CA->>CA: auth, admin, decodeStrict, serverFromRequest
CA->>DB: GetServer, không cho đổi name
CA->>CA: checkHostAllow và checkHostnameFree khi đổi hostname hoặc node_client
CA->>CA: requireRecentLogin cho các thay đổi nguy hiểm
CA->>DB: UpdateServer khóa theo server, kế hoạch thu hồi ServerRevokePlan
DB->>DB: xóa grant của account bị gỡ, thu hồi cert theo principal, thu hồi host cert, ghi mốc node_client
DB-->>CA: removed_accounts, revoked_certs, revoked_host_certs
opt đổi node_client và admin_api bật
CA->>KC: DeleteNodeClient client cũ do SSHTrust tạo
end
CA->>DB: audit server.update kèm before và số thu hồi
CA-->>ADM: 200 server và các số liệu thu hồi
```

Mã nguồn: `internal/server/access.go:adminUpdateServer`; `internal/policy/access.go:ServerRevokePlan`; `internal/registry/postgres_access.go:UpdateServer`.

Nhánh lỗi và luật an toàn:

- 400: `provision_node_client` (chỉ khi tạo), đổi `name`, hostname hay node_client sai; 404; 409 hostname trùng hoặc `node_client` đã gắn server khác; 401/403 do `fresh`.
- Mọi thay đổi `env` thu hồi cert mọi account (cert cấp theo luật dev không sống trên prod); đổi độ nhạy cảm hoặc yêu cầu phần cứng thu hồi account tương ứng; account bị gỡ luôn bị thu hồi và grant của nó bị xóa. Đổi hostname hoặc `node_client` thu hồi host cert tương ứng. Đổi `node_client` xóa ghim sub và mốc xoay.
- Việc xóa client cũ trên Keycloak chỉ là best-effort (ghi `old_node_client_removed` và ghi chú); lỗi không làm hỏng cập nhật.
- Lỗi DB ghi audit `server.update` `error`, trả 500. `tags` và nhóm không bị đổi ở endpoint này.
- Audit: `server.update`.

### 3.27 Xóa server

Xóa server và mọi thứ gắn với nó, thu hồi cert, tùy chọn xóa client Keycloak do SSHTrust tạo.

Endpoint: `DELETE /v1/admin/servers/{id}` (admin + fresh `server.delete`).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant KC as Keycloak
ADM->>CA: DELETE /v1/admin/servers/:id
CA->>CA: auth, admin, fresh server.delete
CA->>DB: DeleteServer khóa theo server, giao dịch
DB->>DB: xóa server, cascade tài khoản, grant, thành viên nhóm, tag, phiên cài
DB->>DB: thu hồi cert người dùng theo principal của mọi account
DB->>DB: thu hồi host cert theo hostname và node_client
DB-->>CA: server cũ và số thu hồi
opt server có node_client và admin_api bật
CA->>KC: DeleteNodeClient chỉ khi do SSHTrust tạo cho đúng server
KC-->>CA: Removed, NotManaged hoặc NotFound
end
CA->>DB: audit server.delete
CA-->>ADM: 200 revoked_certs, revoked_host_certs, node_client_removed
```

Mã nguồn: `internal/server/access.go:adminDeleteServer`; `internal/server/nodeclient.go:removeNodeClient`; `internal/registry/postgres_access.go:DeleteServer`.

Nhánh lỗi và luật an toàn:

- 404 `không tìm thấy server`; 500 kèm audit `server.delete` `error`; 401/403 do `fresh`.
- Lỗi Keycloak khi xóa client không chặn xóa server: trả `node_client_removed=false` kèm ghi chú (thiếu role `manage-clients`, token không được chấp nhận, hoặc lỗi chung) để admin xóa thủ công. Client Keycloak không do SSHTrust tạo giữ nguyên.
- Audit: `server.delete`.

### 3.28 Tạo phiên cài một lần cho node

Admin tạo lệnh `curl ... | sudo bash` có hiệu lực ngắn; secret của node được niêm bằng chính token trong URL.

Endpoint: `POST /v1/admin/servers/{id}/install-sessions` (admin + fresh `install_session.create`; thân tùy chọn `ttl_seconds` 60..3600, mặc định 900). Cần `public_url` và `keycloak.admin_api`, nếu không 409.

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant KC as Keycloak
ADM->>CA: POST /v1/admin/servers/:id/install-sessions
CA->>CA: auth, admin, fresh install_session.create
CA->>CA: kiểm public_url, NodeClients, template, scriptSafe
CA->>DB: GetServer phải có node_client hợp lệ
CA->>CA: CheckProvisionableNodeClient với policy.hosts
CA->>KC: IsManagedNodeClient client do SSHTrust tạo cho server này
CA->>DB: ClearExpiredInstallSecrets và PurgeInstallSessions
CA->>KC: ReadNodeClientSecret đọc secret hiện tại
CA->>CA: sealInstallSecret HKDF từ token ngẫu nhiên 256-bit, AES-GCM
CA->>DB: CreateInstallSession lưu sha256 token, thay phiên cũ chưa dùng
CA->>DB: audit install_session.create
CA-->>ADM: 201 command, install_url, expires_at, no-store
```

Mã nguồn: `internal/server/installsession.go:adminCreateInstallSession,sealInstallSecret,newInstallToken`; `internal/registry/postgres_install.go:CreateInstallSession`.

Nhánh lỗi và luật an toàn:

- 400 `ttl_seconds` ngoài khoảng hoặc JSON sai; 404 server không có; 409: thiếu `public_url`, tắt `admin_api`, server chưa có `node_client`, tên hoặc client không nhúng an toàn, policy.hosts tin client mà không ghim sub, client không do CA tạo, secret hiện tại không nhúng an toàn (cần xoay secret trước), server vừa bị xóa.
- 500 khi template script thiếu placeholder hoặc `public_url` không an toàn; 502 khi không kiểm tra/đọc được Keycloak; 403 `keycloak_forbidden` khi admin thiếu `manage-clients`.
- Lỗi sau khi bắt đầu đọc secret ghi audit `install_session.create` `error` (chi tiết không chứa secret). Token chỉ có trong phản hồi này; DB chỉ giữ hash và ciphertext. Tạo phiên mới thay (`superseded`) phiên chưa dùng.
- Audit: `install_session.create`.

### 3.29 Xoay client secret của node

Tạo lại secret client Keycloak của node, thu hồi host cert, hủy phiên cài, ghi mốc xoay để từ chối token cũ.

Endpoint: `POST /v1/admin/servers/{id}/node-client/rotate-secret` (admin + fresh `node_client.rotate_secret`). Cần `keycloak.admin_api`, nếu không 409.

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant KC as Keycloak
ADM->>CA: POST /v1/admin/servers/:id/node-client/rotate-secret
CA->>CA: auth, admin, fresh node_client.rotate_secret
CA->>DB: GetServer phải có node_client, policy.hosts không tin mà không ghim sub
CA->>KC: RotateNodeClientSecret chỉ client do SSHTrust tạo cho server này
KC-->>CA: secret mới
CA->>KC: PurgeRotatedSecret xóa secret cũ nếu realm có secret-rotation
CA->>DB: RotateNodeClient ghi mốc xoay và thu hồi host cert cùng giao dịch
CA->>DB: CancelInstallSessions hủy phiên cài chưa dùng
opt chưa có sub ghim
CA->>KC: ServiceAccountSubject rồi PinNodeClientSub
end
CA->>DB: audit node_client.rotate_secret không chứa secret
CA-->>ADM: 200 node_client_secret, revoked_host_certs, cancelled_install_sessions, no-store
```

Mã nguồn: `internal/server/nodeclient_rotate.go:adminRotateNodeClientSecret,pinNodeClient`; `internal/registry/postgres_access.go:RotateNodeClient`; `internal/keycloakadmin/keycloakadmin.go:RotateNodeClientSecret,PurgeRotatedSecret`.

Nhánh lỗi và luật an toàn:

- 409: thiếu admin_api, server chưa có `node_client`, policy.hosts không ghim sub, client không do SSHTrust tạo (`ErrNotManaged`); 404 server không có.
- 403 `keycloak_forbidden`; 502 khi Keycloak lỗi (`secret có thể đã bị đổi hoặc chưa`, audit `node_client.rotate_secret` `error` nhưng không có secret).
- Lỗi purge secret cũ không chặn: trả `rotated_secret_purge_failed=true` (secret cũ có thể còn hiệu lực đến khi Keycloak bỏ); 404 hoặc 405 ghi `rotated_secret_purge_skipped`. Purge chạy trước khi ghi mốc để mọi token cấp bằng secret cũ đều có `iat` không vượt mốc.
- Sau mốc xoay, token của client đó có `iat` không lớn hơn mốc cộng 60 giây bị từ chối 403 ở `hosts/sign`, `node/principals`, `node/events`.
- Lỗi ghi mốc hoặc thu hồi host cert chỉ ghi vào audit (`revoke_host_certs_failed`) và log; trả 200 vẫn có secret mới.
- Audit: `node_client.rotate_secret`.

### 3.30 Grant: tạo, liệt kê, xóa

Cấp quyền `<server>:<account>` cho người dùng, nhóm, realm role, thiết bị hoặc mọi người, theo server, nhóm server hoặc tag. Xóa grant thu hồi cert liên quan trong cùng giao dịch.

Endpoint: `GET /v1/admin/grants` (admin; `server_id`, `server_group_id`, `tag`, `target_type`, `subject_type`, `subject`, `limit`, `cursor`); `POST /v1/admin/grants` (admin + fresh `grant.create`); `DELETE /v1/admin/grants/{id}` (admin).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
participant KC as Keycloak
ADM->>CA: POST /v1/admin/grants
CA->>CA: auth, admin, fresh grant.create, decodeStrict, validateGrantRequest
CA->>DB: GetServer hoặc GetServerGroup theo target_type
CA->>CA: account phải có trên server, everyone không cho principal nhạy cảm
opt subject là user
CA->>KC: LookupUser người dùng phải tồn tại và đang bật
end
opt subject là device
CA->>DB: GetDevice không cho thiết bị đã thu hồi
end
CA->>DB: CreateGrant
CA->>DB: audit grant.create
CA-->>ADM: 201 GrantResponse
ADM->>CA: DELETE /v1/admin/grants/:id
CA->>DB: DeleteGrantDetail xóa grant và thu hồi cert theo phạm vi chủ thể
CA->>DB: audit grant.delete kèm revoked_certs, revoked_principals
CA-->>ADM: 200 revoked_certs
ADM->>CA: GET /v1/admin/grants với bộ lọc, limit, cursor
CA->>DB: CountGrants và ListGrants, X-Total-Count và Next-Cursor
CA-->>ADM: 200 danh sách GrantResponse
```

Mã nguồn: `internal/server/access.go:adminCreateGrant,adminDeleteGrant,adminListGrants,checkGrantDevice`; `internal/server/validate.go:validateGrantRequest`; `internal/server/directory.go:checkGrantUser`; `internal/registry/postgres_access.go:DeleteGrantDetail,revokeScope`.

Nhánh lỗi và luật an toàn:

- Tạo, 400: mục tiêu/chủ thể/`account`/`expires_at` (tương lai, tối đa 10 năm)/`reason` sai; role dành cho mọi người dùng Keycloak (`offline_access`, `uma_authorization`, `default-roles-*`) bị từ chối; `root` hoặc principal nhạy cảm cho `everyone` bị từ chối; account không có trên server; user không có hoặc bị vô hiệu hóa trên Keycloak (khi admin_api bật; tắt thì chỉ kiểm regex); mã `device_not_found`.
- Tạo, 404 server hoặc nhóm không có; 409 `grant này đã tồn tại`, mã `device_revoked`; 502 khi Keycloak lỗi (grant chưa tạo), 403 `keycloak_forbidden` khi thiếu `view-users`.
- Xóa: 404; 500 kèm audit `grant.delete` `error`. Thu hồi theo chủ thể: `user` thu hồi cert của user đó, `device` của thiết bị đó, `group`/`role`/`everyone` của mọi người mang principal đó.
- Liệt kê: 400 cho bộ lọc, `limit` ngoài `1..GrantsMaxLimit`, `cursor` thiếu `limit` hoặc hỏng.
- Audit: `grant.create`, `grant.delete`.

### 3.31 Nhóm server

Quản lý nhóm server để cấp quyền theo nhóm. Thêm thành viên cấp quyền ngay, bỏ thành viên và xóa nhóm thu hồi cert.

Endpoint: `GET/POST /v1/admin/server-groups`; `GET/PUT/DELETE /v1/admin/server-groups/{id}`; `POST /v1/admin/server-groups/{id}/members` (admin + fresh `server_group.add_members`); `DELETE /v1/admin/server-groups/{id}/members/{server_id}` (admin). Còn lại: admin, không fresh.

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: POST /v1/admin/server-groups name, description, server_ids
CA->>CA: auth, admin, decodeStrict, validateGroupRequest, validServerIDs
CA->>DB: CreateServerGroup
CA->>DB: audit server_group.create
CA-->>ADM: 201 ServerGroupResponse
ADM->>CA: POST /v1/admin/server-groups/:id/members
CA->>CA: fresh server_group.add_members
CA->>DB: AddServerGroupMembers khóa nhóm rồi từng server
CA->>DB: audit server_group.add_members
CA-->>ADM: 200 nhóm và danh sách đã thêm
ADM->>CA: DELETE /v1/admin/server-groups/:id/members/:server_id
CA->>DB: RemoveServerGroupMember cùng giao dịch thu hồi cert theo grant nhóm
CA->>DB: audit server_group.remove_member
CA-->>ADM: 200 revoked_certs
ADM->>CA: DELETE /v1/admin/server-groups/:id
CA->>DB: DeleteServerGroup xóa grant của nhóm và thu hồi cert
CA->>DB: audit server_group.delete
CA-->>ADM: 200 deleted_grants, revoked_certs
```

Mã nguồn: `internal/server/servergroups.go:adminCreateServerGroup,adminUpdateServerGroup,adminDeleteServerGroup,adminAddServerGroupMembers,adminRemoveServerGroupMember`; `internal/registry/postgres_groups.go`.

Nhánh lỗi và luật an toàn:

- 400: tên nhóm không khớp `^[a-z0-9][a-z0-9.-]{0,62}$`, `description` sai, `server_ids` không hợp lệ hoặc có server không tồn tại (chưa thêm gì), `server_ids` trong `PUT` (chỉ khi tạo), danh sách rỗng ở `members`; 404 nhóm hoặc thành viên không có; 409 trùng tên.
- Đổi tên nhóm không đổi quyền và không thu hồi (grant gắn theo `id`). `PUT` không đụng thành viên.
- Khóa theo thứ tự cố định (nhóm trước, từng server theo id) tránh deadlock; danh sách thành viên đọc lại sau khi giữ khóa.
- Audit: `server_group.create`, `server_group.update`, `server_group.delete`, `server_group.add_members`, `server_group.remove_member`; xóa/bỏ thành viên có `revoked_principals`; lỗi ghi `error`.

### 3.32 Tag của server

Đặt toàn bộ tập tag của server (thay thế). Thêm tag mới có thể cấp quyền tức thì nên cần đăng nhập gần đây; chỉ gỡ tag thì thu hồi.

Endpoint: `PUT /v1/admin/servers/{id}/tags` (admin; fresh trong handler khi có tag mới `server.tags.add`); `GET /v1/admin/tags` (admin).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: PUT /v1/admin/servers/:id/tags
CA->>CA: auth, admin, normalizeTagsRequest tối đa 16 tag, thiếu tags thì 400
CA->>DB: GetServer
CA->>CA: có tag mới không
alt có tag mới
CA->>CA: requireRecentLogin server.tags.add
end
CA->>DB: SetServerTags khóa tag toàn cục và server, thu hồi cert theo tag bị gỡ
alt ErrTagAddNotAllowed vì tag đổi giữa chừng
CA->>CA: requireRecentLogin rồi thử lại với adds true
end
CA->>DB: audit server.tags kèm before, added, removed, revoked_certs
CA-->>ADM: 200 server, added, removed, revoked_certs
ADM->>CA: GET /v1/admin/tags
CA->>DB: ListServers và ListGrants tag
CA-->>ADM: 200 tag đang dùng kèm số server và grant
```

Mã nguồn: `internal/server/servergroups.go:adminSetServerTags,adminListTags,normalizeTagsRequest`; `internal/registry/postgres_groups.go:SetServerTags`.

Nhánh lỗi và luật an toàn:

- 400 tag không khớp `^[a-z0-9][a-z0-9-]{0,31}$` (chữ hoa bị từ chối), quá 16 tag, thiếu `tags`; 404; 401/403 do `fresh` chỉ khi có tag mới.
- Kiểm "có tag mới" được lặp lại trong giao dịch: nếu tag đổi giữa lúc đọc và ghi, giao dịch hủy (`ErrTagAddNotAllowed`) và CA đòi đăng nhập lại.
- Tag tên `prod` không làm server thành prod; chỉ `env` quyết định.
- Audit: `server.tags`.

### 3.33 Quản lý host_allow do admin

Admin thêm hoặc gỡ mẫu hostname chung (hợp với `policy.host_allow` của cấu hình) mà node của server trong registry được xin host cert.

Endpoint: `GET /v1/admin/host-allow` (admin); `POST /v1/admin/host-allow` và `DELETE /v1/admin/host-allow?pattern=` (admin + fresh `host_allow.add|remove`, `auditedAdminTarget`, rate limit 30/phút/sub cho cả hai).

```mermaid
sequenceDiagram
participant ADM as Admin portal
participant CA as CA server
participant DB as Registry (PostgreSQL)
ADM->>CA: POST /v1/admin/host-allow pattern
CA->>CA: auth, admin, fresh host_allow.add, reached
CA->>CA: rateLimited hostAllow theo sub
CA->>CA: decodeStrict, NormalizeHostAllowPattern
CA->>CA: mẫu đã có trong cấu hình thì 409 host_allow_exists
CA->>DB: ListServers đếm server khớp
CA->>DB: AddHostAllow tối đa số mẫu admin, audit trong cùng giao dịch
CA->>CA: hostPatterns.invalidate xóa cache client-config
CA-->>ADM: 201 HostAllowEntry kèm cảnh báo mẫu rộng
ADM->>CA: DELETE /v1/admin/host-allow?pattern=...
CA->>DB: ListHostAllow, mẫu phải do admin thêm
CA->>CA: strandedServers tính server mất quyền xin cert
CA->>DB: DeleteHostAllow, audit trong cùng giao dịch
CA-->>ADM: 200 pattern và affected_servers
```

Mã nguồn: `internal/server/hostallow.go:adminAddHostAllow,adminRemoveHostAllow,adminListHostAllow,effectiveHostAllow`; `internal/policy/hostallow.go`; `internal/registry/postgres_hostallow.go`.

Nhánh lỗi và luật an toàn:

- Thêm: 400 body/mẫu sai (denied); 409 `host_allow_exists` (đã có trong cấu hình hoặc trong danh sách); 409 `host_allow_limit` (tối đa số mẫu admin); 429; 500 kèm audit `error`.
- Gỡ: 400 cần đúng một tham số `pattern`; 409 `config_managed` khi mẫu nằm trong cấu hình (chỉ gỡ bằng sửa file cấu hình rồi khởi động lại); 404 không có mẫu; 429.
- Gỡ mẫu không thu hồi cert host đã cấp (R2-06), chỉ chặn cấp mới; muốn cắt ngay thì đổi hostname, `node_client`, xoay secret hoặc xóa server.
- Thay đổi có hiệu lực ngay với `hosts/sign` (đọc mỗi request); `client-config` ngay trên replica này, trễ tối đa 5 giây ở replica khác.
- Mọi từ chối 403 do chuỗi admin cũng sinh audit `denied`.
- Audit: `host_allow.add`, `host_allow.remove`.

### 3.34 Ký chứng chỉ qua Vault, xác minh cert Vault trả về và gia hạn token Vault

CA không giữ khóa CA khi dùng Vault: CA tự quyết định nội dung, Vault ký, CA kiểm lại cert Vault trả về trước khi trao ra ngoài.

Endpoint: nội bộ (`VaultIssuer.IssueUser`/`IssueHost`; `RunTokenRenewal` chạy nền).

```mermaid
sequenceDiagram
participant CA as CA server
participant V as Vault
CA->>CA: checkNames từ chối principal rỗng, chứa dấu phẩy, khoảng trắng hoặc ký tự điều khiển
CA->>V: POST mount/sign/role kèm public_key, valid_principals, ttl, key_id, extensions
V-->>CA: signed_key
CA->>CA: parse phải là certificate
CA->>CA: verifyCert serial khác 0
CA->>CA: verifyCert loại cert, khóa, key_id, tập principal đúng
CA->>CA: verifyCert chữ ký đúng khóa CA đã nạp
CA->>CA: verifyCert hạn không vượt TTL cộng 2 phút, đã hiệu lực, critical options và extensions khớp
CA-->>CA: trả cert hoặc từ chối
loop gia hạn token nền
CA->>V: lookup-self
V-->>CA: ttl, period, policies
CA->>V: renew-self khi còn khoảng nửa TTL
end
```

Mã nguồn: `internal/ca/vault.go:IssueUser,IssueHost,sign,verifyCert`; `internal/ca/vault_token.go:RunTokenRenewal`; `internal/ca/ca.go:LocalIssuer,checkNames,randomSerial`.

Nhánh lỗi và luật an toàn:

- Vault 401 hoặc 403 trả `ErrVaultTokenRejected` (ERROR log tối đa một lần mỗi phút), hướng dẫn tạo token mới; HTTP khác 200 là lỗi; cert không khớp yêu cầu bị từ chối và log ERROR (role hoặc mount sai không được mở rộng cert). Redirect của Vault không bao giờ được theo; token chỉ ở header `X-Vault-Token`, không vào log hay lỗi.
- Token gia hạn không bao giờ làm CA thoát: lỗi được thử lại với backoff 30 giây đến 5 phút; token root, ttl 0 hoặc không renewable chỉ WARN và dừng gia hạn.
- `LocalIssuer` (dev): ký bằng khóa file, `ValidAfter` lùi 1 phút (user) hoặc 5 phút (host), serial ngẫu nhiên khác 0; từ chối hai khóa CA trùng nhau.
- `KeyId` của cert host do Vault chọn, không được pin.

### 3.35 Job nền: retention audit và dọn phiên cài

Hai goroutine chạy cùng tiến trình CA, mỗi replica tự chạy.

Endpoint: không có (nền).

```mermaid
sequenceDiagram
participant CA as CA server
participant DB as Registry (PostgreSQL)
loop mỗi giờ cộng nhiễu tối đa 10 phần trăm
CA->>DB: PurgeAudit xóa audit cũ hơn retention_days trừ sự kiện của cert còn hạn
CA->>DB: xóa issued_certs và host_certs hết hạn quá retention
end
loop mỗi 10 phút
CA->>DB: ClearExpiredInstallSecrets xóa ciphertext của phiên hết hạn
CA->>DB: PurgeInstallSessions xóa phiên hết hạn quá 24 giờ
end
```

Mã nguồn: `internal/server/audit.go:RunAuditRetention`; `internal/server/installsession.go:RunInstallSessionCleanup,CleanupInstallSessions`; `internal/registry/postgres_audit.go:PurgeAudit`.

Nhánh lỗi và luật an toàn:

- `retention_days` bằng 0 thì `RunAuditRetention` thoát ngay (giữ vô hạn). Lỗi chỉ log, không dừng vòng lặp.
- Audit của cert còn hạn không bao giờ bị xóa. Phiên cài hết hạn bị xóa ciphertext trước, xóa dòng sau.
- Cũng nhân dịp tạo phiên cài mới, `adminCreateInstallSession` gọi dọn ngay một lần.
- Không sinh audit.

## Bảng tra cứu CA

### (a) Mọi route

Cột "Auth": `public` không cần token; `human` token người dùng của bất kỳ client nào (từ chối service account); `node` token service account của client node; `admin` = `human` + nhóm `AdminGroup` + azp là client admin portal hoặc elevated; `fresh` = `admin` + đăng nhập gần đây (+ client elevated nếu cấu hình); `fresh*` = fresh có điều kiện trong handler. Cột "Audit action" là action ghi bởi route đó.

| Method | Path | Auth | Handler | Audit action |
| --- | --- | --- | --- | --- |
| GET | `/healthz` | public | hàm nặc danh trong `Handler` | không |
| GET | `/v1/ca/user.pub` | public | `userCA` | không |
| GET | `/v1/client-config` | public (120/phút/IP) | `clientConfig` | không |
| GET | `/v1/krl` | public (120/phút/IP) | `krl` | không |
| GET | `/v1/krl/host` | public (120/phút/IP) | `hostKRL` | không |
| GET | `/install.sh` | public (120/phút/IP) | `installScript` | không |
| GET | `/dl/{name}` | public (120/phút, binary 10/phút/IP) | `download` | không |
| GET | `/i/{token}` | public (token một lần, 120/phút/IP) | `installSessionScript` | `install_session.consume` |
| mọi method khác | `/i/{token}` | public | `installSessionScript` (trả 405) | không |
| POST | `/v1/devices` | human (20/giờ/sub) | `enroll` | `device.enroll` |
| GET | `/v1/devices` | human | `listDevices` | không |
| POST | `/v1/devices/{id}/revoke` | human, chủ thiết bị hoặc admin | `revokeDevice` | `device.revoke` |
| POST | `/v1/ssh/sign` | human (30/phút/sub) | `sign` | `cert.issue`, `cert.deny` |
| POST | `/v1/hosts/sign` | node, kiểm trong handler (10/phút/sub) | `hostSign` | `host_cert.issue`, `host_cert.deny` |
| GET | `/v1/servers` | human | `myServers` | không |
| GET | `/v1/node/principals` | node | `nodePrincipals` | không |
| POST | `/v1/node/events` | node (ngân sách theo client) | `nodeEvents` | `ssh.login`, `ssh.login_failed` |
| GET | `/v1/audit/me` | human | `myAudit` | không |
| POST | `/v1/admin/devices/{id}/approve` | fresh (`device.approve`) | `approveDevice` | `device.approve` |
| POST | `/v1/admin/devices/{id}/attest` | fresh (`device.attest`), `auditedAdmin` | `attestDevice` | `device.attest` (ok và denied) |
| DELETE | `/v1/admin/devices/{id}/attest` | admin, `auditedAdmin` | `unattestDevice` | `device.unattest` (ok và denied) |
| DELETE | `/v1/admin/devices/{id}` | fresh (`device.delete`), `auditedAdmin` | `adminDeleteDevice` | `device.delete` (ok, denied, error) |
| POST | `/v1/admin/users/{sub}/revoke` | admin | `revokeUser` | `user.revoke` |
| GET | `/v1/admin/devices` | admin | `adminListDevices` | không |
| GET | `/v1/admin/users` | admin | `adminListUsers` | không |
| GET | `/v1/admin/users/{username}/access` | admin | `adminUserAccess` | không |
| GET | `/v1/admin/directory/users` | admin (60/phút/sub) | `adminDirectoryUsers` | không |
| GET | `/v1/admin/features` | admin | `adminFeatures` | không |
| GET | `/v1/admin/servers` | admin | `adminListServers` | không |
| POST | `/v1/admin/servers` | admin, fresh* (tạo client hoặc gắn `node_client`) | `adminCreateServer` | `server.create` |
| GET | `/v1/admin/servers/{id}` | admin | `adminGetServer` | không |
| PUT | `/v1/admin/servers/{id}` | admin, fresh* (node_client, env, thêm account, hostname) | `adminUpdateServer` | `server.update` |
| DELETE | `/v1/admin/servers/{id}` | fresh (`server.delete`) | `adminDeleteServer` | `server.delete` |
| POST | `/v1/admin/servers/{id}/install-sessions` | fresh (`install_session.create`) | `adminCreateInstallSession` | `install_session.create` |
| POST | `/v1/admin/servers/{id}/node-client/rotate-secret` | fresh (`node_client.rotate_secret`) | `adminRotateNodeClientSecret` | `node_client.rotate_secret` |
| GET | `/v1/admin/grants` | admin | `adminListGrants` | không |
| POST | `/v1/admin/grants` | fresh (`grant.create`) | `adminCreateGrant` | `grant.create` |
| DELETE | `/v1/admin/grants/{id}` | admin | `adminDeleteGrant` | `grant.delete` |
| GET | `/v1/admin/server-groups` | admin | `adminListServerGroups` | không |
| POST | `/v1/admin/server-groups` | admin | `adminCreateServerGroup` | `server_group.create` |
| GET | `/v1/admin/server-groups/{id}` | admin | `adminGetServerGroup` | không |
| PUT | `/v1/admin/server-groups/{id}` | admin | `adminUpdateServerGroup` | `server_group.update` |
| DELETE | `/v1/admin/server-groups/{id}` | admin | `adminDeleteServerGroup` | `server_group.delete` |
| POST | `/v1/admin/server-groups/{id}/members` | fresh (`server_group.add_members`) | `adminAddServerGroupMembers` | `server_group.add_members` |
| DELETE | `/v1/admin/server-groups/{id}/members/{server_id}` | admin | `adminRemoveServerGroupMember` | `server_group.remove_member` |
| PUT | `/v1/admin/servers/{id}/tags` | admin, fresh* (khi có tag mới) | `adminSetServerTags` | `server.tags` |
| GET | `/v1/admin/tags` | admin | `adminListTags` | không |
| GET | `/v1/admin/host-allow` | admin | `adminListHostAllow` | không |
| POST | `/v1/admin/host-allow` | fresh (`host_allow.add`), `auditedAdminTarget` (30/phút/sub) | `adminAddHostAllow` | `host_allow.add` (ok và denied) |
| DELETE | `/v1/admin/host-allow` | fresh (`host_allow.remove`), `auditedAdminTarget` (30/phút/sub) | `adminRemoveHostAllow` | `host_allow.remove` (ok và denied) |
| GET | `/v1/admin/audit` | admin | `adminAudit` | không |
| GET | `/v1/admin/certs` | admin | `adminCerts` | không |

Khớp 1-1 với `api/openapi.yaml` (54 cặp method và path). Không có route nào ghi trong tài liệu mà chưa cài; không có tính năng nào ghi "chưa cài" trong phạm vi CA server, trừ các mục liệt kê sau:

- Bộ xác minh attestation thật (`AttestationVerifier` ngoài `NoAttestation`): chưa cài, `attested` luôn false.
- Listener Keycloak gọi `POST /v1/admin/users/{sub}/revoke` tự động: chưa cài (chỉ gọi tay bằng token admin portal).
- Metrics, rate limit dùng chung giữa các replica: chưa cài (bộ đếm trong bộ nhớ từng replica).
- Tách nhiệm vụ cho `approve`: chưa cài (R5-02).

### (b) Ma trận chủ thể x endpoint

"Có" = được phép; "Không" = bị từ chối. Cột Client CLI/app là token người dùng của client công khai (CLI, app macOS, app iOS); Admin portal là token người dùng trong `AdminGroup` cấp cho client portal; Admin elevated là token client nâng quyền với `auth_time` còn mới; Node là token service account của client node. Token Admin của client CLI bị `admin` từ chối (403) mọi route `/v1/admin/*`.

| Endpoint | Công khai | Client CLI/app (user) | Node | Admin portal | Admin elevated và login mới |
| --- | --- | --- | --- | --- | --- |
| `/healthz`, `/v1/ca/user.pub`, `/v1/client-config`, `/v1/krl`, `/v1/krl/host`, `/install.sh`, `/dl/*` | Có | Có | Có | Có | Có |
| `GET /i/{token}` | Có (cần token một lần) | Có | Có | Có | Có |
| `POST /v1/devices`, `GET /v1/devices` | Không | Có | Không | Có | Có |
| `POST /v1/devices/{id}/revoke` | Không | Có, chỉ thiết bị của mình | Không | Có, của người khác | Có |
| `POST /v1/ssh/sign`, `GET /v1/servers`, `GET /v1/audit/me` | Không | Có | Không | Có (như user) | Có (như user) |
| `POST /v1/hosts/sign` | Không | Không (403) | Có, theo policy | Không | Không |
| `GET /v1/node/principals`, `POST /v1/node/events` | Không | Không | Có, đúng server của mình | Không | Không |
| `/v1/admin/*` loại GET, DELETE grant, remove member, unattest, revoke user, nhóm tạo, đổi tên, xóa nhóm, tags khi chỉ gỡ | Không | Không | Không | Có | Có |
| `/v1/admin/*` nguy hiểm (approve, attest, delete device, delete server, install-sessions, rotate-secret, tạo grant, thêm thành viên nhóm, host-allow ghi, tag mới, PUT/POST server có điều kiện) | Không | Không | Không | Không nếu có client elevated (401 `reauth_required` `elevated=true`); có nếu login mới khi không cấu hình elevated | Có |

Ghi chú: chủ thể "user" là mọi token người có `aud` CA, kể cả khi gọi bằng client admin portal. Admin muốn dùng chức năng user (ssh/sign) vẫn dùng như một user; ngược lại token CLI của admin không dùng được `/v1/admin/*`.

### (c) Mã audit action

Lấy từ `internal/api/types.go` (hằng `Action*`).

| Action | Sự kiện sinh ra | Kết quả có thể |
| --- | --- | --- |
| `device.enroll` | `POST /v1/devices` thành công; từ chối do attestation `enforce` lỗi, khóa đã bị xóa, quá 5 thiết bị pending | ok, denied |
| `device.approve` | admin duyệt thiết bị `pending` | ok |
| `device.revoke` | chủ hoặc admin thu hồi thiết bị | ok |
| `device.attest` | admin xác nhận phần cứng; mọi từ chối kể cả 403 của chuỗi admin | ok, denied |
| `device.unattest` | admin gỡ xác nhận (thu hồi cert); từ chối | ok, denied |
| `device.attest_revoked_policy` | lúc khởi động khi `admin_attestation` tắt và có cert bị thu hồi (nguồn `ca`, không actor) | ok |
| `device.delete` | admin xóa hẳn thiết bị; từ chối; lỗi DB | ok, denied, error |
| `cert.issue` | `POST /v1/ssh/sign` cấp cert (kèm grant_ids, via, matched_*) | ok |
| `cert.deny` | sign bị từ chối: thiết bị lạ, proof sai, policy từ chối, quyền đổi trong lúc cấp | denied |
| `host_cert.issue` | `POST /v1/hosts/sign` cấp cert host | ok |
| `host_cert.deny` | hosts/sign bị từ chối: không phải node, proof sai, ngoài phạm vi, token cũ sau xoay, server đổi giữa chừng | denied |
| `server.create` | tạo server (kể cả seed); tạo client Keycloak lỗi thì ghi `error` rồi rollback | ok, error |
| `server.update` | sửa server kèm số thu hồi; lỗi DB | ok, error |
| `server.delete` | xóa server kèm số thu hồi; lỗi DB | ok, error |
| `server.tags` | đặt tag của server | ok, error |
| `grant.create` | tạo grant (kể cả seed) | ok |
| `grant.delete` | xóa grant kèm thu hồi; lỗi DB | ok, error |
| `user.revoke` | admin thu hồi mọi thiết bị và cert của một user | ok, error |
| `ssh.login` | node báo đăng nhập thành công (nguồn `node:<client>`, có `verified`) | ok |
| `ssh.login_failed` | node báo đăng nhập thất bại | denied |
| `install_session.create` | admin tạo phiên cài; lỗi đọc secret hoặc lưu | ok, error |
| `install_session.consume` | `GET /i/{token}` tiêu thụ phiên; lỗi sau khi phiên đã bị đốt | ok, error |
| `node_client.rotate_secret` | admin xoay secret client node; lỗi Keycloak | ok, error |
| `host_allow.add` | admin thêm mẫu host_allow; từ chối | ok, denied, error |
| `host_allow.remove` | admin gỡ mẫu; từ chối | ok, denied, error |
| `server_group.create` | tạo nhóm server | ok |
| `server_group.update` | đổi tên hoặc mô tả nhóm | ok |
| `server_group.delete` | xóa nhóm kèm grant và thu hồi | ok, error |
| `server_group.add_members` | thêm server vào nhóm | ok |
| `server_group.remove_member` | bỏ server khỏi nhóm kèm thu hồi | ok, error |

## Chỗ mã khác tài liệu

Mã là nguồn sự thật; các điểm dưới đây lệch với `docs/*.md` hoặc `api/openapi.yaml` hiện có.

1. `PostgresStore.CheckSchema` không được gọi ở đâu ngoài test. `docs/vi/dev/keys.md` mục 8 (đoạn R6-01b) nói `cmd/sshtrust-ca` gọi nó sau khi kết nối DB và CA dừng khi thiếu migration; thực tế `cmd/sshtrust-ca/main.go` chỉ gọi `registry.NewPostgresStore` (chỉ `Ping`), nên CA chưa áp migration vẫn lên, `/healthz` trả 200 rồi các endpoint chạm cột mới trả 500. Danh sách `RequiredMigrations` khớp 18 tệp `migrations/0001..0018`.
2. `rate_limits.auth_failed_per_minute` được `config` đọc và kiểm tra (`config.go:160,753`) nhưng `cmd/sshtrust-ca/main.go` không truyền vào `server.Limits.AuthFailedPerMinute`, nên giá trị cấu hình bị bỏ qua và luôn dùng mặc định 120/phút/IP (tài liệu `docs/vi/dev/keys.md` mục 12 và `openapi.yaml` nói cấu hình được). Ba giới hạn sign (30/phút), enroll (20/giờ), hosts/sign (10/phút) cũng không cấu hình được.
3. `POST /v1/hosts/sign` trả 403 (không phải 400) khi hostnames quá `MaxHostnames` (16) và khi proof sai (mã khớp thiết kế, nhưng `openapi.yaml` ở mô tả 400 chỉ nêu JSON hoặc `host_public_key` lỗi; chưa xác nhận phần 403 của openapi có nêu hai trường hợp này vì không đọc hết mô tả).
4. `revokeDevice` (thu hồi thiết bị của mình) dùng hai bước DB riêng (`SetDeviceStatus` rồi `RevokeCertsForDevice`), không nằm trong một giao dịch; `docs/vi/dev/keys.md` mục 3.2 chỉ mô tả giao dịch nguyên tử cho `DELETE /v1/admin/devices/{id}`. Lỗi ở bước hai trả 500 khi thiết bị đã `revoked` (không xin cert mới được) nhưng cert còn hạn chưa vào KRL cho tới khi admin thu hồi lại (gọi lại endpoint là idempotent).
5. `GET /i/{token}` với phương thức khác GET trả 405 qua route `/i/{token}` không kèm method, route này không có trong `openapi.yaml` (chỉ mô tả GET).

## Route hoặc hành vi chưa chắc

- Hành vi chi tiết của `MemoryStore` (dev, không PostgreSQL) với khóa, giao dịch và bia mộ không được rà từng dòng; các sơ đồ mô tả PostgreSQL.
- Chi tiết SQL của `SetServerTags`, `AddServerGroupMembers`, `RemoveServerGroupMember`, `DeleteServerGroup` (thứ tự khóa và thu hồi) lấy từ `docs/vi/dev/access.md` mục 4, không đọc từng câu lệnh.
- Hành vi `keycloakadmin` (`CreateNodeClient`, `RotateNodeClientSecret`, `PurgeRotatedSecret`) chỉ đọc qua giao diện `NodeClientManager`, thuộc tính `sshtrust_server_id` đánh dấu client do SSHTrust quản lý.
