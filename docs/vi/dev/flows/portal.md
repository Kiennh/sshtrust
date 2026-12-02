## 5. Luồng admin portal, app Apple/mobile và phần kế hoạch

Phạm vi mục này: `web/admin` (admin portal), `apple/` (SSHTrustKit, app macOS, app iOS), `mobile/*`, và các phần chưa cài (gateway, agent client, Telegram). Ghi chú ký hiệu trong sơ đồ: đường dẫn có tham số viết `:id` (thay cho `{id}` trong openapi) vì Mermaid không cho dấu ngoặc nhọn trong nhãn. Mã trạng thái, tên endpoint, tên trường giữ nguyên tiếng Anh.

Quy ước participant dùng chung: U = người dùng/quản trị viên, ADM = admin portal (trình duyệt), APP = app Apple, C = client CLI, KC = Keycloak, CA = CA server, DB = registry PostgreSQL, V = Vault, N = node agent, S = sshd, GW = gateway (dự kiến). Riêng mục 5.21 thêm `TG` (Telegram), không nằm trong bảng chung.

### 5.0 Bản đồ thành phần và ranh giới tin cậy

Sơ đồ cho thấy ai nói chuyện với ai bằng giao thức và credential nào. Ranh giới tin cậy quan trọng: (1) CA là nơi duy nhất quyết định cấp quyền, mọi client chỉ là bên xin; (2) khóa CA nằm ở Vault, CA chỉ gọi `sign`; (3) sshd chỉ tin User CA public key + KRL + file principals do node đồng bộ; (4) admin portal chỉ gọi `/v1/admin/*` và CA từ chối token của client khác (CLI, app) dù cùng người dùng; (5) gateway chưa tồn tại nên phiên prod chưa được ghi.

```mermaid
flowchart LR
  subgraph USR["Máy người dùng"]
    ADM["Admin portal - SPA trong trình duyệt"]
    C["CLI sshtrust"]
    APP["App Apple - iOS và macOS"]
    SSHC["ssh client hoặc terminal nhúng iOS"]
  end
  KC["Keycloak - realm công ty"]
  subgraph CAZ["Vùng CA"]
    CA["sshtrust-ca - stateless"]
    DB[("PostgreSQL - registry và audit")]
    V["Vault - SSH secrets engine"]
  end
  subgraph SRV["Server SSH"]
    N["sshtrust-node"]
    S["sshd"]
  end
  GW["Gateway ghi phiên - DỰ KIẾN, chưa cài"]
  ADM -->|"OIDC PKCE - client sshtrust-admin, token nâng quyền sshtrust-admin-elevated"| KC
  C -->|"OIDC PKCE hoặc Device Grant - client sshtrust-client"| KC
  APP -->|"OIDC PKCE - ASWebAuthenticationSession, client iOS hoặc client CLI"| KC
  ADM -->|"HTTPS Bearer token admin - /v1/admin/*"| CA
  C -->|"HTTPS Bearer token người dùng + PoP ký bằng khóa thiết bị"| CA
  APP -->|"HTTPS Bearer token + PoP, hoặc gọi CLI trên macOS"| CA
  CA -->|"Keycloak Admin API bằng chính token của admin - chỉ khi admin_api"| KC
  CA -->|"verify JWT qua JWKS - issuer, aud sshtrust-ca, azp"| KC
  CA -->|"SQL - thiết bị, grant, cert, audit"| DB
  CA -->|"HTTPS token Vault trong biến môi trường - mount/sign/role"| V
  N -->|"client credentials Keycloak - service account của node"| KC
  N -->|"HTTPS Bearer node - principals, events, hosts/sign"| CA
  N -->|"GET công khai - user.pub, krl, krl/host"| CA
  N -->|"ghi file - TrustedUserCAKeys, RevokedKeys, principals, host cert"| S
  SSHC -->|"SSH publickey bằng cert người dùng"| S
  SSHC -.->|"DỰ KIẾN - ssh -J, cert SSHTrust"| GW
  GW -.->|"DỰ KIẾN - SSH bằng cert ngắn hạn cho gateway"| S
  SSHC -->|"GET công khai - client-config, krl/host, user.pub"| CA
```

Mã nguồn: `internal/server/server.go` (bảng route và middleware `auth`, `human`, `admin`, `fresh`), `internal/ca/vault.go`, `cmd/sshtrust-node/main.go`, `api/openapi.yaml`.

Nhánh lỗi và luật an toàn:

- CA nhận `/v1/admin/*` chỉ từ token có `azp` là `keycloak.admin_portal_client` hoặc `admin_elevated_client` và user thuộc nhóm admin (`authorizeAdmin`, `internal/server/server.go`); token của client CLI luôn 403.
- CA không có service account Keycloak: mọi lần gọi Keycloak Admin API dùng access token của admin đang thao tác (không lưu).
- Node chỉ giữ User CA public key; không bao giờ có khóa CA.
- Gateway (đường nét đứt) chưa có mã; cho tới khi có, prod không có ghi phiên và không có cơ chế ép đi qua gateway (xem 5.19).

---

### 5.1 Đăng nhập admin portal

Admin portal là SPA React đăng nhập Keycloak bằng Authorization Code + PKCE (S256) với client public riêng `sshtrust-admin`. Token chỉ nằm trong bộ nhớ.

Điểm vào: mở URL portal (ví dụ `http://localhost:5173` khi dev, `http://localhost:5174` khi chạy `make up`); `Gate` trong `web/admin/src/App.tsx` tự chuyển sang Keycloak nếu chưa có phiên.

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant KC as Keycloak
  participant CA as CA server
  U->>ADM: Mở portal
  ADM->>ADM: loadConfig đọc VITE_OIDC_ISSUER, CLIENT_ID, ADMIN_GROUP
  ADM->>ADM: getUser trong InMemoryWebStorage - rỗng
  ADM->>KC: signinRedirect code + PKCE S256, scope openid profile
  KC->>U: Trang đăng nhập, MFA theo chính sách realm
  U->>KC: Nhập thông tin
  KC->>ADM: Redirect /auth/callback với code và state
  ADM->>KC: Đổi code lấy token, client public sshtrust-admin
  KC-->>ADM: access token có groups, aud sshtrust-ca, auth_time
  ADM->>ADM: Đọc claim groups, isAdmin chỉ để ẩn hiện UI
  alt không thuộc nhóm admin
    ADM-->>U: Màn Không có quyền truy cập
  else thuộc nhóm admin
    ADM->>CA: GET /v1/admin/features Bearer token
    CA->>CA: auth - JWT, aud, typ Bearer - rồi inAdminGroup, azp, guard H1
    CA-->>ADM: features - install_sessions, user_directory, reauth_max_age_seconds, host_allow
    ADM-->>U: Hiện menu 8 mục, tải trang
  end
  loop mỗi lần token sắp hết hạn
    ADM->>KC: signinSilent làm mới token
  end
  U->>ADM: Đăng xuất
  ADM->>KC: signoutRedirect và xóa token nâng quyền trong bộ nhớ
```

Mã nguồn: `web/admin/src/auth/AuthProvider.tsx`, `web/admin/src/App.tsx`, `web/admin/src/config.ts`, `web/admin/src/auth/useFeatures.ts`, `internal/server/server.go` (`authorizeAdmin`).

Nhánh lỗi và luật an toàn:

- Token (access và refresh) chỉ ở `InMemoryWebStorage`; tải lại trang là đăng nhập lại qua SSO Keycloak. Chỉ `state` và PKCE verifier tạm nằm trong `sessionStorage`.
- Nhóm admin đọc từ claim `groups` chỉ để ẩn hiện UI; CA kiểm tra lại ở mọi `/v1/admin/*`.
- 401 thường (token hết hạn hoặc sai) thì `onUnauthorized` gọi `login()` ngay. `AccessTokenExpired` và `SilentRenewError` cũng gọi `login()`.
- 403 `keycloak_forbidden`, `auth_time_missing`, `portal_token_overprivileged` là lỗi cấu hình hoặc quyền Keycloak: portal hiển thị thông điệp của CA, không đăng nhập lại (tránh vòng lặp).
- Guard H1: nếu có client nâng quyền mà token thường mang `realm-management/manage-clients` thì CA từ chối mọi `/v1/admin/*` bằng 403 `portal_token_overprivileged`.
- Thiếu biến `VITE_*` bắt buộc: trang báo "Cấu hình chưa hợp lệ" (`main.tsx`).
- `features` lỗi thì coi như tính năng tắt (`useFeatures` trả null).

---

### 5.2 Nâng quyền cho thao tác nguy hiểm (đăng nhập lại, WWW-Authenticate)

17 thao tác nguy hiểm của CA (danh sách ở `AdminReauthOps`) đòi token của client nâng quyền `sshtrust-admin-elevated` có `auth_time` mới (mặc định tối đa 5 phút, `admin_reauth_max_age`). Portal lấy token đó bằng popup `prompt=login`, giữ nguyên form, rồi tự chạy lại thao tác.

Điểm vào: bất kỳ nút nguy hiểm nào (duyệt thiết bị, tạo grant, tạo phiên cài, xoay secret, xóa server, thêm host_allow...), bọc bởi `useDangerous().run()` trong `web/admin/src/lib/useDangerous.tsx`.

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant KC as Keycloak
  participant CA as CA server
  U->>ADM: Bấm thao tác nguy hiểm
  ADM->>ADM: needsPrompt - có token nâng quyền còn hạn không
  opt chưa có hoặc sắp hết hạn
    ADM-->>U: ReauthDialog Cần đăng nhập lại
    U->>ADM: Bấm Đăng nhập lại - trong cú bấm để popup không bị chặn
    ADM->>KC: signinPopup client sshtrust-admin-elevated, prompt=login, max_age=0, PKCE
    KC->>U: Nhập lại thông tin, MFA theo chính sách
    KC->>ADM: /auth/popup-callback chuyển URL về cửa sổ chính bằng postMessage
    ADM->>KC: Đổi code lấy token trong cửa sổ chính
    ADM->>ADM: So sub với phiên thường, giữ trong ElevatedTokenHolder
  end
  ADM->>CA: Request nguy hiểm kèm Bearer token nâng quyền
  CA->>CA: s.fresh - azp là admin_elevated_client, auth_time không quá max age
  alt đạt
    CA-->>ADM: 2xx, đã ghi và audit
  else quá cũ hoặc sai client
    CA-->>ADM: 401 reauth_required, WWW-Authenticate insufficient_user_authentication, max_age, elevated
    ADM->>ADM: Đọc code trong body, không đọc header. Lấy token mới
    ADM->>CA: Thử lại đúng một lần
  end
```

Mã nguồn: `web/admin/src/lib/reauthFlow.ts` (`runWithReauth`), `web/admin/src/lib/elevated.ts`, `web/admin/src/lib/dangerous.ts`, `web/admin/src/api/client.ts`, `web/admin/src/auth/PopupCallback.tsx`, `internal/server/reauth.go` (`requireRecentLogin`, `reauthChallenge`).

Nhánh lỗi và luật an toàn:

- Hai kiểm tra phía CA: azp phải là client nâng quyền (nếu cấu hình), rồi `auth_time` không quá `admin_reauth_max_age` (lệch tương lai tối đa 30 giây). Kiểm tra chạy TRƯỚC mọi thao tác ghi DB hoặc gọi Keycloak.
- Token thiếu `auth_time`: 403 `auth_time_missing` (không đăng nhập lại vì vô ích).
- Portal đọc `code` trong body JSON chứ không phụ thuộc header `WWW-Authenticate` (header vẫn được CA gửi theo RFC 9470).
- Thử lại đúng một lần; lần hai vẫn bị từ chối thì báo lỗi, không lặp.
- Token nâng quyền phải cùng `sub` với phiên thường (`sameSubject`); khác thì từ chối (`mismatch`). Bỏ khi exp còn dưới 20 giây hoặc `auth_time` quá hạn; đăng xuất cũng xóa.
- Popup bị chặn hoặc đóng: hộp thoại báo, người dùng bấm lại. Không chuyển hướng toàn trang vì token chỉ ở bộ nhớ.
- CA trả 401 thường cho request đã gửi token nâng quyền (thường thiếu mapper audience `sshtrust-ca`): `onElevatedRejected` bỏ token đó, hiện thông điệp cấu hình, không đăng nhập lại ngầm.
- 403 `keycloak_forbidden` ở token thường: nút "Đăng nhập lấy quyền" mở cùng popup rồi chạy lại thao tác (`elevateThenRetry`); `createApi` nhớ route đã cần token nâng quyền.
- Không đặt `VITE_OIDC_ELEVATED_CLIENT_ID`: hành vi cũ, `reauthenticate()` chuyển hướng `prompt=login max_age=0`, form mất, thao tác không tự lặp lại; nếu CA đòi `elevated: true` thì portal báo lỗi cấu hình.
- Thao tác điều kiện (`conditional`): tạo server khi có `provision_node_client` hoặc gắn `node_client` lúc `host_allow` bật; sửa server khi đổi `node_client`, `env`, thêm account, đổi hostname (với node và host_allow); đặt tag khi có tag mới. CA kiểm lại trong giao dịch (`runWithReauthOnDemand` xử lý trường hợp UI tưởng không nguy hiểm).

---

### 5.3 Thiết bị: duyệt, thu hồi, xác nhận phần cứng, xóa hẳn

Admin quản lý vòng đời thiết bị đã enroll (`pending` -> `active` -> `revoked`), kèm xác nhận phần cứng thủ công khi chưa có attestation thật.

Điểm vào: `/devices` (`web/admin/src/pages/DevicesPage.tsx`), bộ lọc `?status=` và `?owner=`.

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Mở Thiết bị, lọc trạng thái pending
  ADM->>CA: GET /v1/admin/devices?status=pending
  CA->>DB: ListDevices
  CA-->>ADM: Danh sách kèm owner, key_protection, attestation_method
  U->>ADM: Bấm Duyệt
  ADM->>CA: GET /v1/admin/grants?subject_type=device - quyền cấp riêng của thiết bị
  ADM-->>U: Hộp xác nhận hiện quyền sẵn có và cảnh báo khóa phần mềm
  U->>ADM: Xác nhận, token nâng quyền theo 5.2
  ADM->>CA: POST /v1/admin/devices/:id/approve
  CA->>DB: SetDeviceStatus pending thành active, có điều kiện trạng thái
  CA-->>ADM: 204, hoặc 409 nếu không còn pending
  U->>ADM: Bấm Xác nhận phần cứng với ghi chú 10 đến 500 ký tự
  ADM->>CA: POST /v1/admin/devices/:id/attest body note
  CA->>CA: Từ chối self_attest nếu thiết bị của chính admin, software_key, platform_attested
  CA->>DB: attestation_method=admin, ghi audit device.attest
  U->>ADM: Bấm Thu hồi
  ADM->>CA: POST /v1/devices/:id/revoke
  CA->>DB: status revoked và RevokeCertsForDevice vào KRL
  U->>ADM: Bấm Xóa hẳn, gõ lại tên thiết bị
  ADM->>CA: DELETE /v1/admin/devices/:id
  CA->>DB: Thu hồi cert, xóa grant gắn thiết bị, đánh dấu khóa không đăng ký lại
```

Mã nguồn: `web/admin/src/pages/DevicesPage.tsx`, `web/admin/src/components/DeviceAttestation.tsx`, `web/admin/src/components/DeviceDeleteDialog.tsx`, `web/admin/src/lib/deviceAttest.ts`, `web/admin/src/lib/deviceDelete.ts`, `internal/server/server.go` (`approveDevice`, `revokeDevice`), `internal/server/attest.go`, `internal/server/devicedelete.go`.

Nhánh lỗi và luật an toàn:

- Nguy hiểm (cần token nâng quyền): duyệt (`opApproveDevice`), xác nhận phần cứng (`opAttestDevice`), xóa hẳn (`opDeleteDevice`). KHÔNG nguy hiểm: thu hồi thiết bị, gỡ xác nhận (`DELETE .../attest`, thu hồi mọi cert còn hạn của thiết bị): thu hồi không bao giờ bị làm chậm.
- Duyệt chỉ đi `pending` -> `active` có điều kiện trạng thái: thiết bị đã bị thu hồi trả 409, một lần duyệt muộn không hoàn tác được thu hồi.
- Thu hồi dùng `POST /v1/devices/:id/revoke` (route người dùng): chủ thiết bị thu hồi bằng bất kỳ client nào; người khác phải là admin qua client admin portal.
- `attest` bị từ chối với `self_attest` (thiết bị của chính admin), `admin_attestation_disabled` (cờ tắt), `device_not_active`, `software_key`, `platform_attested`. Chỉ khi `features.admin_attestation` bật mới hiện nút.
- `Device.attested` là giá trị hiệu lực của CA; xác nhận thủ công màu cam, KHÔNG phải bằng chứng phần cứng (portal hiện câu cảnh báo).
- Xóa hẳn: 403 `self_delete`, 409 `device_deleted` khi đăng ký lại cùng khóa; audit được giữ.
- Rủi ro đã ghi nhận: admin duyệt được thiết bị của chính mình (docs/vi/dev/keys.md mục 10, R5-02); thiết bị khóa phần mềm vẫn không vào prod nếu không có admin khác attest.
- Hộp xác nhận hiện đối tượng và hậu quả, hiển thị `revoked_certs` trả về.

---

### 5.4 Người dùng: xem quyền hiệu lực và thu hồi người dùng

Trang Users cho admin xem người dùng đã biết, quyền trực tiếp, cert còn hạn, thiết bị; và thu hồi toàn bộ quyền của một người (cut-off khẩn cấp).

Điểm vào: `/users`, `/users/:username` (`web/admin/src/pages/UsersPage.tsx`).

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Mở Người dùng
  ADM->>CA: GET /v1/admin/users
  CA->>DB: Tổng hợp người dùng từ thiết bị, cert, grant
  CA-->>ADM: Danh sách UserSummary
  U->>ADM: Chọn một username
  ADM->>CA: GET /v1/admin/users/:username/access
  CA->>DB: Đọc grant user, device và grant nhóm hoặc tag đã trải theo server
  CA-->>ADM: Quyền với trường via, cert còn hạn
  ADM->>CA: GET /v1/admin/devices?owner=username
  CA-->>ADM: Thiết bị của người này
  U->>ADM: Bấm Thu hồi người dùng, gõ lại tên
  loop mỗi sub của người dùng
    ADM->>CA: POST /v1/admin/users/:sub/revoke
    CA->>DB: SetDeviceStatus revoked cho mọi thiết bị
    CA->>DB: RevokeCertsForOwner đưa serial vào KRL
    CA->>DB: Ghi audit user.revoke
    CA-->>ADM: 204
  end
```

Mã nguồn: `web/admin/src/pages/UsersPage.tsx`, `internal/server/server.go` (`revokeUser`, `adminUserAccess`, `adminListUsers`), `docs/vi/dev/access.md` mục 6 (`via`).

Nhánh lỗi và luật an toàn:

- Thu hồi người dùng KHÔNG cần đăng nhập lại (thu hồi không bị làm chậm) nhưng bắt gõ lại tên trong hộp xác nhận.
- Chỉ thu hồi thiết bị và cert; không vô hiệu tài khoản Keycloak. Người dùng còn đăng nhập được và có thể enroll lại (thiết bị mới ở `pending` cần admin duyệt).
- `/access` trải grant `user` và `device` nhắm nhóm hoặc tag thành một dòng mỗi server; grant `group`, `role`, `everyone` không có ở đây (docs/vi/dev/access.md mục 6).
- Portal chỉ biết `sub` qua danh sách người dùng; một username có thể ứng với nhiều `sub` nên portal lặp qua từng `sub`.

---

### 5.5 Cấp và xóa quyền (Grants)

Admin cấp quyền principal `<server>:<account>` cho user, nhóm, role, thiết bị hoặc `everyone`, nhắm server, nhóm server hoặc tag. Tạo grant là thao tác nguy hiểm; xóa grant thu hồi cert còn hạn.

Điểm vào: `/grants` và form `GrantForm` (`web/admin/src/pages/GrantsPage.tsx`, `web/admin/src/components/GrantForm.tsx`).

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Mở Quyền, chọn server
  ADM->>CA: GET /v1/admin/grants?server_id=...
  CA-->>ADM: Danh sách grant, ma trận account x chủ thể
  U->>ADM: Gõ tên người dùng để chọn
  ADM->>CA: GET /v1/admin/directory/users?q=... khi features.user_directory
  CA->>KC: Tìm người dùng bằng token của admin, role view-users
  KC-->>CA: Danh sách
  U->>ADM: Điền chủ thể, mục tiêu, account, hạn, lý do rồi gửi
  ADM->>ADM: Hiện cảnh báo prod hoặc root, chạy dangerous.run theo 5.2
  ADM->>CA: POST /v1/admin/grants
  CA->>CA: s.fresh opCreateGrant, kiểm everyone không cho root hoặc prod
  CA->>KC: Xác minh username tồn tại và đang bật, khi admin_api
  CA->>DB: Tạo grant, ghi audit grant.create
  CA-->>ADM: 201 Grant
  U->>ADM: Bấm Xóa một grant, hộp xác nhận
  ADM->>CA: DELETE /v1/admin/grants/:id
  CA->>DB: Xóa grant và đưa serial cert mang principal vào KRL, cùng giao dịch
  CA-->>ADM: revoked_certs
```

Mã nguồn: `web/admin/src/components/GrantForm.tsx`, `web/admin/src/pages/GrantsPage.tsx`, `web/admin/src/lib/grantTarget.ts`, `web/admin/src/lib/grantSubject.ts`, `internal/server/server.go` (`adminCreateGrant`, `adminDeleteGrant`), `internal/policy`, `docs/vi/dev/access.md`.

Nhánh lỗi và luật an toàn:

- Mọi `POST /v1/admin/grants` luôn cần token nâng quyền (`opCreateGrant`); `DELETE` không cần.
- `everyone` không bao giờ cho principal nhạy cảm: server `env=prod`, account `root`, hoặc khớp `policy.sensitive`. Chặn ở API (400) và lặp lại ở policy lúc cấp cert (phòng thủ chiều sâu).
- Grant `device` (`subject` = ID thiết bị): 400 `device_not_found`, 409 `device_revoked`.
- Khi `admin_api` bật, tên người dùng không có hoặc bị vô hiệu trên Keycloak bị từ chối; Keycloak lỗi thì 502 và không tạo grant.
- Xóa grant `group`, `role`, `everyone` thu hồi cert của MỌI người mang principal (CA không biết cert đến từ grant nào); người còn quyền khác chỉ cần xin cert mới.
- Bảng "Theo người dùng, nhóm, thiết bị" dùng `GET /v1/admin/grants` phân trang con trỏ (`limit` 1..500, header `X-Next-Cursor`, `X-Total-Count`).
- Quyền được tính lúc xin cert, không nhân bản theo server (docs/vi/dev/access.md mục 1).

---

### 5.6 Tạo và sửa server, tự tạo client Keycloak cho node

Admin tạo server (hostname, address, port, env, account) và có thể để CA tạo client Keycloak cho `sshtrust-node` ngay bằng token của admin. Secret chỉ hiện một lần.

Điểm vào: `/servers` (tạo) và `/servers/:id` (sửa) với `ServerForm` (`web/admin/src/components/ServerForm.tsx`).

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Mở form Tạo server
  ADM->>CA: GET /v1/admin/features
  CA-->>ADM: node_client_provisioning, host_allow, install_sessions
  U->>ADM: Điền name, hostname, address, env, accounts, node_client, tick tạo client
  ADM->>ADM: serverCreateIsDangerous - provision hoặc gắn node_client lúc host_allow bật
  ADM->>CA: POST /v1/admin/servers provision_node_client=true, token nâng quyền
  CA->>CA: s.fresh opProvisionNodeClient trước mọi ghi
  CA->>DB: Tạo server
  CA->>KC: CreateNodeClient bằng token admin, role manage-clients, ghi attribute sshtrust_server_id
  KC-->>CA: client_id, secret, sub của service account
  CA->>DB: Ghim node_client_sub, ghi audit server.create
  CA-->>ADM: 201 server kèm node_client_secret chỉ một lần
  ADM-->>U: SecretField hiện secret kèm hướng dẫn cài node
  U->>ADM: Sửa server, đổi env hoặc thêm account
  ADM->>CA: PUT /v1/admin/servers/:id với dangerous nếu node_client, env, account mới, hostname đổi
  CA->>DB: Cập nhật, đổi env thì thu hồi mọi cert còn hạn của account trên server
  CA-->>ADM: ServerUpdateResponse kèm revoked_certs
```

Mã nguồn: `web/admin/src/components/ServerForm.tsx`, `web/admin/src/pages/ServerDetailPage.tsx`, `web/admin/src/lib/provision.ts`, `web/admin/src/lib/dangerous.ts`, `internal/server/nodeclient.go`, `internal/keycloakadmin`, `internal/server/reauth.go`.

Nhánh lỗi và luật an toàn:

- Fail-closed: Keycloak lỗi thì thao tác trả lỗi; node đang chạy không bị ảnh hưởng. Server đã tạo mà tạo client thất bại hoặc server đổi giữa chừng được xử lý bằng `errServerChanged`.
- Client ID đã tồn tại: 409 (CA không nhận client có sẵn). Xóa server hoặc đổi `node_client` chỉ xóa client do SSHTrust tạo (attribute `sshtrust_server_id`), không bao giờ xóa client tạo tay.
- `provision_node_client` bị từ chối (400) nếu `policy.hosts` tin client này mà không ghim subject (`CheckProvisionableNodeClient`).
- Thiếu quyền `manage-clients`: 403 `keycloak_forbidden`, portal hiện nút "Đăng nhập lấy quyền".
- Đổi `env` (mọi chiều) là thao tác nguy hiểm và thu hồi mọi cert còn hạn của các account trên server. Thêm account cũng nguy hiểm vì grant nhóm, tag, everyone có thể đã nhắm account đó.
- Secret chỉ có trong response tạo server (và xoay secret). Reverse proxy, WAF, log không được ghi response body của `POST /v1/admin/servers`, `/i/*`.
- Server tên `prod-*` bị coi nhạy theo `policy.sensitive` độc lập với trường `env`.

---

### 5.7 Phiên cài node một lần (install session)

Admin tạo một link dùng một lần `curl -fsSL <public_url>/i/<token> | sudo bash`. Link chứa secret client node nên là credential.

Điểm vào: `InstallSessionCard` ở `/servers/:id` (`web/admin/src/components/InstallSessionCard.tsx`); chỉ khi `features.install_sessions` bật, nếu không portal hiện hướng dẫn cài thủ công 4 bước.

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  participant N as Server mới
  U->>ADM: Bấm Tạo lệnh cài
  ADM->>CA: POST /v1/admin/servers/:id/install-sessions ttl_seconds 60 đến 3600, token nâng quyền
  CA->>CA: s.fresh opCreateInstallSession
  CA->>KC: IsManagedNodeClient rồi ĐỌC secret hiện tại bằng token admin, không xoay
  KC-->>CA: secret
  CA->>DB: Lưu SHA-256 của token và secret mã hóa AES-GCM bằng khóa dẫn xuất từ token
  CA->>DB: Hủy phiên cũ chưa dùng của server
  CA-->>ADM: 201 lệnh curl chứa token, expires_at
  ADM-->>U: Hiện lệnh, đồng hồ đếm ngược, cảnh báo không dán vào chat có xem trước link
  U->>N: Chạy lệnh trên server
  N->>CA: GET /i/:token không xác thực
  CA->>DB: ConsumeInstallSession nguyên tử, xóa ciphertext
  CA-->>N: Script cài kèm client_id, server, secret
  N->>CA: Node chạy, đăng nhập Keycloak, GET user.pub, krl, principals
```

Mã nguồn: `web/admin/src/components/InstallSessionCard.tsx`, `web/admin/src/lib/installSession.ts`, `web/admin/src/lib/installLinkWarning.ts`, `internal/server/installsession.go`, `internal/server/nodeinstall.go`.

Nhánh lỗi và luật an toàn:

- Chỉ `GET` tiêu thụ token. `HEAD` và `OPTIONS` của trình unfurl không tiêu thụ; nhưng một `GET` từ unfurl vẫn lấy mất secret mà node thật không biết: cấm dán link vào chat, email, ticket có xem trước. Nghi ngờ lộ thì xoay secret (5.8).
- Token chỉ xuất hiện trong response tạo; DB chỉ giữ hash và ciphertext; token và secret không vào log hay audit.
- `GET /i/:token` có rate limit theo IP; token sai định dạng 404 không chạm DB; template cài thiếu chỗ nhúng thì 500 TRƯỚC khi tiêu thụ.
- Tạo phiên 409 khi CA chưa có `public_url` hoặc `keycloak.admin_api`, server chưa có `node_client`, hoặc client không do SSHTrust tạo; 502 khi Keycloak lỗi.
- Tạo phiên không đổi gì ở Keycloak: node đang chạy với secret cũ vẫn chạy.
- Phiên hết hạn hoặc bị thay thế bị dọn bởi `RunInstallSessionCleanup`.

---

### 5.8 Xoay secret client của node

Admin tạo lại secret client node khi nghi lộ. Secret cũ chết ngay; cert host do client đó xin bị thu hồi.

Điểm vào: nút Xoay secret ở `/servers/:id` (`ServerDetailPage.tsx`, `reauth="node-secret-rotate"`).

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Bấm Xoay secret, đọc cảnh báo hậu quả
  ADM->>CA: POST /v1/admin/servers/:id/node-client/rotate-secret, token nâng quyền
  CA->>CA: s.fresh opRotateNodeClientSecret
  CA->>KC: RotateNodeClientSecret bằng token admin, chỉ client do SSHTrust tạo
  KC-->>CA: secret mới
  CA->>KC: PurgeRotatedSecret nếu realm có client policy secret-rotation
  CA->>DB: RotateNodeClient trong một giao dịch
  Note over CA,DB: ghi mốc node_client_rotated_at và thu hồi cert host của client
  CA->>DB: CancelInstallSessions của server
  CA->>DB: Ghi audit node_client.rotate_secret, không chứa secret
  CA-->>ADM: 200 secret mới và rotated_secret_purge_failed nếu có
  ADM-->>U: SecretField hiện một lần, nhắc cấu hình lại node
```

Mã nguồn: `internal/server/nodeclient_rotate.go`, `web/admin/src/pages/ServerDetailPage.tsx`, `web/admin/src/lib/nodeSecret.ts`, `web/admin/src/lib/rotatedSecret.ts`, `docs/vi/dev/keys.md` mục 9.

Nhánh lỗi và luật an toàn:

- Secret mới chỉ ở response (`Cache-Control: no-store`), không lưu, không log, không audit.
- Token đã cấp bằng secret cũ còn hợp lệ offline tới `exp`: CA ghi mốc `node_client_rotated_at` và từ chối token của client đó có `iat` không lớn hơn mốc (R2-01, migration 0017). Chỉ xoay khi mọi bản CA đã lên bản biết mốc.
- Realm có policy `secret-rotation`: CA hủy "rotated secret" trước khi ghi mốc; hủy lỗi thì báo `rotated_secret_purge_failed` (R3-03), phải xoay lại, không làm mất secret mới.
- 409 khi CA không bật `admin_api`, server chưa có `node_client`, hoặc client không do SSHTrust tạo.
- Phiên cài chưa dùng bị hủy vì giữ secret cũ.

---

### 5.9 Nhóm server và tag

Admin gom server vào nhóm hoặc gắn tag để cấp quyền theo nhóm hoặc tag. Thêm vào nhóm và thêm tag mới là cấp quyền (nguy hiểm); bỏ ra là thu hồi.

Điểm vào: `/server-groups`, `/server-groups/:id`, thẻ `ServerTagsCard` ở `/servers/:id` (`web/admin/src/pages/ServerGroup*.tsx`).

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Tạo nhóm name, description
  ADM->>CA: POST /v1/admin/server-groups
  CA->>DB: Tạo nhóm, không cần đăng nhập lại vì chưa có grant
  U->>ADM: Thêm server vào nhóm
  ADM->>CA: POST /v1/admin/server-groups/:id/members server_ids, token nâng quyền
  CA->>CA: s.fresh opAddServerGroupMembers
  CA->>DB: Thêm thành viên, ghi audit
  U->>ADM: Đặt tag cho một server
  ADM->>ADM: tagsAdded so với tag đã lưu
  ADM->>CA: PUT /v1/admin/servers/:id/tags, dangerous nếu có tag mới
  CA->>DB: Thay toàn bộ tag, kiểm lại trong giao dịch có thêm tag mới không
  U->>ADM: Bỏ server khỏi nhóm
  ADM->>CA: DELETE /v1/admin/server-groups/:id/members/:server_id
  CA->>DB: Xóa thành viên và đưa cert của principal bị ảnh hưởng vào KRL, cùng giao dịch
  U->>ADM: Xóa nhóm
  ADM->>CA: DELETE /v1/admin/server-groups/:id
  CA->>DB: Xóa grant của nhóm, thu hồi cert, xóa nhóm
  CA-->>ADM: revoked_certs
```

Mã nguồn: `web/admin/src/pages/ServerGroupsPage.tsx`, `web/admin/src/pages/ServerGroupDetailPage.tsx`, `web/admin/src/components/ServerTagsCard.tsx`, `web/admin/src/components/AddMembersDialog.tsx`, `web/admin/src/lib/serverGroups.ts`, `docs/vi/dev/access.md`, `internal/server` (handler server group, tag).

Nhánh lỗi và luật an toàn:

- Tên nhóm `^[a-z0-9][a-z0-9.-]{0,62}$` duy nhất; tag `^[a-z0-9][a-z0-9-]{0,31}$`, tối đa 16 tag mỗi server, so khớp chính xác; tag tên `prod` không làm server thành prod.
- Đổi tên nhóm không thu hồi gì (grant gắn theo `id`). `PUT .../server-groups/:id` chỉ nhận name và description, gửi `server_ids` thì 400.
- Không cần đăng nhập lại: tạo nhóm, đổi tên, xóa nhóm, bỏ thành viên, chỉ gỡ tag.
- Đồng thời (PostgreSQL, nhiều bản CA): khóa theo thứ tự cố định (hàng nhóm `FOR UPDATE` hoặc khóa tag, rồi advisory lock từng server theo id); danh sách thành viên đọc sau khi đã giữ khóa nên thành viên vừa thêm song song không bị bỏ sót khi thu hồi.
- Thêm account vào server (`PUT /v1/admin/servers/:id`) cũng là cấp quyền (xem 5.6).

---

### 5.10 Host allow (mẫu hostname được cấp host certificate)

Admin thêm hoặc gỡ mẫu hostname mà node được xin host certificate. Thêm mẫu mở rộng ai có thể được chứng nhận là host nào; cả thêm và gỡ đều là thao tác nguy hiểm.

Điểm vào: `/host-allow` (menu "Host cert", `web/admin/src/pages/HostAllowPage.tsx`).

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Mở Host cert
  ADM->>CA: GET /v1/admin/host-allow
  CA->>DB: Đọc mẫu admin
  CA-->>ADM: Mẫu từ cấu hình CA, mẫu do admin thêm, giới hạn
  U->>ADM: Nhập mẫu hostname chính xác rồi Thêm
  ADM->>CA: POST /v1/admin/host-allow body pattern, token nâng quyền
  CA->>CA: s.fresh opAddHostAllow, kiểm mẫu hợp lệ và số lượng
  CA->>DB: Lưu mẫu, ghi audit host_allow.add, xóa cache host_pattern
  CA-->>ADM: 201 HostAllowEntry
  ADM->>ADM: invalidateFeatures để form server biết host_allow đã đổi
  U->>ADM: Gỡ một mẫu
  ADM->>CA: DELETE /v1/admin/host-allow?pattern=..., token nâng quyền
  CA->>DB: Xóa mẫu, audit host_allow.remove
  CA-->>ADM: Kết quả, chỉ ngăn cấp mới
```

Mã nguồn: `web/admin/src/pages/HostAllowPage.tsx`, `web/admin/src/lib/hostAllow.ts`, `web/admin/src/lib/hostCerts.ts`, `internal/server/hostallow.go`, `internal/server/clientconfig.go`.

Nhánh lỗi và luật an toàn:

- 409 `host_allow_exists`, `host_allow_limit`, `config_managed` (mẫu thuộc cấu hình CA, không gỡ được qua portal).
- Gỡ mẫu CHỈ ngăn cấp mới: host cert đã cấp theo mẫu đó vẫn hợp lệ tới hết `host_ttl` (R2-06). Muốn cắt ngay thì đổi hostname hoặc `node_client` của server, xoay secret, hoặc xóa server (thu hồi cert host).
- Khi `host_allow` hiệu lực khác rỗng, gắn `node_client` có sẵn khi tạo server và đổi hostname server có node trở thành nguy hiểm (5.6), vì node đó xin được host cert cho hostname.
- Mẫu hiệu lực = cấu hình ∪ admin; `host_pattern` trong `/v1/client-config` cập nhật trong tối đa 5 giây giữa các bản CA (cache), ngay lập tức ở bản vừa xử lý.
- README của `web/admin` chưa liệt kê trang này (xem mục "Chỗ mã khác tài liệu").

---

### 5.11 Tra cứu Audit và Chứng chỉ, xuất CSV

Admin tra log truy cập (cấp, từ chối cert, thao tác quản trị, đăng nhập SSH do node báo) và cert đã cấp, lọc theo URL, phân trang con trỏ, xuất CSV.

Điểm vào: `/audit` (`web/admin/src/pages/AuditPage.tsx`), `/certs` (`CertsPage.tsx`).

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Mở Log truy cập, điền bộ lọc user, server, serial, thời gian
  ADM->>ADM: validateAuditView, ghi bộ lọc lên URL query
  ADM->>CA: GET /v1/admin/audit?user=...&limit=100
  CA->>DB: Truy vấn keyset theo thời gian và id
  CA-->>ADM: events và next_cursor
  U->>ADM: Bấm Tải thêm
  ADM->>CA: GET /v1/admin/audit?...&cursor=next_cursor
  U->>ADM: Bấm Xuất CSV
  ADM->>CA: GET /v1/admin/audit?...&format=csv
  CA->>CA: csvSafe vô hiệu công thức bảng tính, giới hạn 10000 dòng
  CA-->>ADM: text/csv, X-SSHTrust-Truncated và X-SSHTrust-Next-Cursor nếu bị cắt
  ADM->>ADM: Đếm bản ghi, thêm BOM, tải file về
  alt kết quả bị cắt và đọc được con trỏ
    U->>ADM: Bấm Xuất tiếp
    ADM->>CA: GET /v1/admin/audit?...&format=csv&cursor=...
  end
  U->>ADM: Mở Chứng chỉ, lọc user, server, đang hiệu lực
  ADM->>CA: GET /v1/admin/certs?active=true&limit=100
  CA-->>ADM: certs và next_cursor
```

Mã nguồn: `web/admin/src/pages/AuditPage.tsx`, `web/admin/src/pages/CertsPage.tsx`, `web/admin/src/lib/auditFilter.ts`, `web/admin/src/lib/csv.ts`, `internal/server/audit.go`, `internal/server/certaudit.go`.

Nhánh lỗi và luật an toàn:

- CSV cắt ở 10000 dòng (`CSV_MAX_ROWS`). Cờ cắt đọc từ header `X-SSHTrust-Truncated`, hoặc dự phòng bằng số dòng khi trình duyệt không đọc được header (CORS chưa expose). Không có con trỏ thì portal hướng dẫn thu hẹp khoảng thời gian.
- `csvSafe` thêm tiền tố vô hiệu ô bắt đầu bằng `=`, `+`, `-`, `@`, tab, CR.
- `format` phải là `json` hoặc `csv` (400 khác). Audit chỉ đọc; không cần đăng nhập lại.
- Dòng `ssh.login` do node gửi: CA đánh dấu `verified` khi serial và `KeyID` khớp cert đã cấp. Thời gian lưu theo `audit.retention_days` (`RunAuditRetention`).
- Lọc `result` nhận `ok`, `denied`, `error` (kiểu `AuditResult`).

---

### 5.12 App iOS: lấy cấu hình CA và đăng nhập

App iOS chỉ nhập một thứ là địa chỉ CA (`ca_url`); issuer, client_id, host_pattern đến từ CA qua `GET /v1/client-config?platform=ios`. Đăng nhập bằng `ASWebAuthenticationSession` + PKCE, redirect `sshtrust://callback`.

Điểm vào: màn Đăng nhập trong `apple/ios/Sources/SSHTrust/Views.swift` -> `AppModel.signIn()` (`apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/AppModel.swift`).

```mermaid
sequenceDiagram
  participant U as Người dùng
  participant APP as App iOS
  participant CA as CA server
  participant KC as Keycloak
  U->>APP: Nhập Địa chỉ CA hoặc dùng giá trị MDM
  APP->>APP: withConfigLock - một thao tác cấu hình tại một thời điểm
  APP->>CA: GET /v1/client-config?platform=ios không token, timeout 10 giây, tối đa 64 KB
  CA-->>APP: issuer, client_id, host_pattern
  APP->>APP: Kiểm từng trường, cache 12 giờ khóa theo ca_url
  APP->>APP: BoundTokenStore gắn token với issuer và client_id
  U->>APP: Bấm Đăng nhập
  APP->>KC: Discovery rồi mở ASWebAuthenticationSession code + PKCE S256, scope openid offline_access
  KC->>U: Đăng nhập trong trình duyệt hệ thống
  KC->>APP: sshtrust://callback?code&state
  APP->>APP: Kiểm state
  APP->>KC: Đổi code lấy token
  KC-->>APP: access token, refresh token
  APP->>APP: Lưu Keychain, token không vào log
  APP->>CA: GET /v1/devices Bearer token
  CA-->>APP: Danh sách thiết bị, quyết định Stage needsEnroll, pending, ready, revoked
```

Mã nguồn: `apple/SSHTrustKit/Sources/SSHTrustKit/OIDC.swift`, `apple/SSHTrustKit/Sources/SSHTrustKit/BoundTokenStore.swift`, `apple/SSHTrustKit/Sources/SSHTrustKit/ASWebAuthenticationBrowser.swift`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/ClientDiscovery.swift`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/Stage.swift`, `internal/server/clientconfig.go`.

Nhánh lỗi và luật an toàn:

- Release chỉ https; Debug cho http tới `localhost`, `127.0.0.1`, `::1`, `keycloak`, `<máy>.local` (`TransportPolicy`).
- Discovery: không theo redirect sang máy khác, không hạ https xuống http; 404 thì báo cần CA API từ 0.12.0; cache cũ (tối đa 7 ngày) chỉ dùng khi CA không trả lời, không bao giờ dùng khi 404, payload hoặc redirect bị từ chối. `signIn` luôn hỏi lại CA (`force`).
- `issuer` đổi so với token đã lưu: token bị xóa cục bộ, không bao giờ gửi refresh hay `id_token_hint` tới issuer khác (`BoundTokenStore`).
- Đổi CA hoặc cấu hình khi đang đăng nhập: bị từ chối "thử lại sau" (`configBusy`). Đổi CA thủ công: hộp xác nhận host đích; lấy cấu hình CA mới trước, thất bại thì giữ CA cũ.
- CA không cấp `host_pattern`: nút Kết nối bị khóa, không rơi về `*`.
- LỆCH ĐÃ XÁC MINH: app iOS không đọc `required_acr` của client-config (API 0.15.0) và `LiveBackend.login()` không truyền `acrValues` (tham số có sẵn trong `OIDCClient.login`). Hệ quả: người dùng iOS vào principal nhạy cảm gặp 403 step-up và chỉ nhận lời nhắc "đăng xuất rồi đăng nhập lại" (xem 5.14), không có `acr_values` tự động như CLI Go.

---

### 5.13 Enroll thiết bị, proof-of-possession và chờ duyệt

App tạo khóa ECDSA P-256 (Secure Enclave trên máy thật, phần mềm trên Simulator), ký `EnrollMessage` để chứng minh sở hữu khóa, gửi `POST /v1/devices`. Thiết bị ở `pending` tới khi admin duyệt (5.3).

Điểm vào: màn Đăng ký thiết bị -> `AppModel.enroll(name:)` -> `LiveBackend.enroll` -> `CAClient.enroll` (`apple/SSHTrustKit/Sources/SSHTrustKit/CAClient.swift`).

```mermaid
sequenceDiagram
  participant U as Người dùng
  participant APP as App iOS
  participant CA as CA server
  participant DB as Registry
  participant ADM as Admin portal
  U->>APP: Nhập tên thiết bị, bấm Đăng ký
  APP->>APP: KeyStoreSelection chọn Secure Enclave hoặc khóa phần mềm
  APP->>APP: deviceKey tạo hoặc nạp khóa P-256, key_protection tương ứng
  APP->>APP: PoP.enrollMessage - sshtrust-enroll-v1, ts, base64 blob khóa
  APP->>APP: Ký, Secure Enclave hỏi Face ID, rồi đóng gói chữ ký SSH wire
  APP->>CA: POST /v1/devices name, platform=ios, os_version, device_public_key, key_protection, timestamp, proof
  CA->>CA: Giới hạn tốc độ theo sub, VerifyProof với MaxClockSkew 2 phút
  CA->>CA: Attestation.Verify - nil nên attested=false, enforce thì 403
  CA->>DB: CreateDeviceLimited status pending, tối đa số pending mỗi chủ
  CA-->>APP: 201 DeviceResponse id, status pending
  APP->>APP: Lưu device_id, Stage pending, poll GET /v1/devices mỗi 5 giây
  ADM->>CA: Admin duyệt thiết bị theo 5.3
  APP->>CA: GET /v1/devices
  CA-->>APP: status active
  APP-->>U: Stage ready, nạp danh sách server
```

Mã nguồn: `apple/SSHTrustKit/Sources/SSHTrustKit/PoP.swift`, `apple/SSHTrustKit/Sources/SSHTrustKit/CAClient.swift`, `apple/SSHTrustKit/Sources/SSHTrustKit/SecureEnclaveKeyStore.swift`, `apple/SSHTrustKit/Sources/SSHTrustKit/SoftwareKeychainKeyStore.swift`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/KeyStoreSelection.swift`, `apple/SSHTrustKit/Tests/SSHTrustKitTests/PoPVectorTests.swift`, `internal/api/types.go` (`EnrollMessage`, `VerifyProof`), `internal/api/testdata/pop_vectors.json`.

Nhánh lỗi và luật an toàn:

- PoP khớp từng byte với Go: `PoP.enrollMessage` = `sshtrust-enroll-v1\n<ts>\n<base64 blob>` (không có `\n` cuối), `signMessage` = `sshtrust-sign-v1\n<ts>\n<device-id>\n<base64 blob khóa user>`. `PoPVectorTests` đọc 12 vector `pop_vectors.json` (accept và reject, gồm lệch đồng hồ, byte thừa, sai khóa); `testResourceMatchesGoFile` báo lỗi nếu bản sao Swift lệch bản Go (đã kiểm: hai file giống hệt). Đổi định dạng = tăng hậu tố `-v1` ở cả hai phía.
- Cửa sổ thời gian PoP ±2 phút (`api.MaxClockSkew`, `PoP.maxClockSkew` = 120 giây): đồng hồ máy lệch thì 400/403 `proof`.
- Khóa Secure Enclave nhưng `attestation(for:)` trả nil (App Attest cần Apple Developer trả phí): CA ghi `attested=false` và coi như khóa phần mềm (TTL ngắn, không vào prod) trừ khi admin xác nhận thủ công (5.3). `require_attestation: enforce` thì enroll bị từ chối 403.
- Loại khóa đã enroll được giữ nguyên (`AppSettings.keyProtection`); muốn đổi phải Cài đặt, "Quên thiết bị", đăng ký lại.
- Mất mạng khi poll: giữ giả định gần nhất (`Stage.resolve`), không tụt về pending.
- 409 `device already enrolled`, quá nhiều thiết bị `pending` mỗi chủ: lỗi hiển thị trong banner.
- Hạn chế đã biết: `EnrollMessage` chưa gắn `sub` (docs/vi/dev/keys.md mục 10, L5).

---

### 5.14 Xin chứng chỉ SSH và chế độ tương thích xuất khóa tạm

Với thiết bị `active`, app xin cert principal `<server>:<account>` bằng `POST /v1/ssh/sign` kèm PoP `SignMessage`. Chế độ tương thích (mặc định tắt, chỉ khóa phần mềm) sinh khóa user tạm để dùng ở app SSH khác.

Điểm vào: chọn dòng `account@server` -> `AppModel.requestCert` (chi tiết chứng chỉ), nút "Tạo khóa tạm + chứng chỉ" -> `AppModel.exportBundle`.

```mermaid
sequenceDiagram
  participant U as Người dùng
  participant APP as App iOS
  participant CA as CA server
  participant DB as Registry
  participant V as Vault
  U->>APP: Chọn account trên một server
  APP->>CA: GET /v1/servers?device_id=... Bearer token
  CA-->>APP: Server, account, sensitive, via, hạn
  APP->>APP: ServerLogic.usableAccounts, đã có cert còn từ 3 phút trở lên thì dùng lại
  APP->>APP: PoP.signMessage - sshtrust-sign-v1, ts, device-id, blob khóa user
  APP->>APP: Khóa thiết bị ký proof, Face ID nếu Secure Enclave
  APP->>CA: POST /v1/ssh/sign device_id, ssh_public_key, principals, timestamp, proof
  CA->>CA: VerifyProof, thiết bị active và đúng chủ, DecideCert theo grant
  CA->>CA: Principal nhạy cảm cần acr, khóa phần mềm bị loại khỏi prod
  CA->>V: Ký user cert, KeyID là username@device-id, TTL ngắn
  V-->>CA: Chứng chỉ
  CA->>DB: RecordCert, recheckIssuance, ghi audit cert.issue
  CA-->>APP: certificate, host_ca, user_ca, hạn
  APP->>APP: Kiểm cert chứa đúng principal và đúng khóa, giữ trong bộ nhớ
  opt chế độ tương thích bật và khóa là phần mềm
    APP->>APP: Sinh khóa user P-256 tạm, chỉ trong bộ nhớ
    APP->>CA: POST /v1/ssh/sign cho khóa tạm, proof do khóa thiết bị ký
    APP-->>U: Sao chép khóa hết hạn sau 60 giây, chia sẻ cert và known_hosts có lọc
  end
```

Mã nguồn: `apple/SSHTrustKit/Sources/SSHTrustKit/CAClient.swift` (`sign`, `servers`), `apple/SSHTrustKit/Sources/SSHTrustKit/Servers.swift`, `apple/SSHTrustKit/Sources/SSHTrustKit/SSHCertificate.swift`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/AppModel.swift` (`requestCert`, `exportBundle`), `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/CertExport.swift`, `internal/server/server.go` (`sign`), `internal/policy/policy.go`.

Nhánh lỗi và luật an toàn:

- `CAError` suy `code` từ thông điệp tiếng Anh của CA: `device_not_active`, `unknown_device`, `step_up_required`, `attestation_required`, `no_principals`, `bad_proof`. `step_up_required` kèm lời nhắc "đăng nhập lại và hoàn tất MFA"; app KHÔNG gửi `acr_values` (xem lệch ở 5.12).
- Cert trả về phải chứa đúng principal đã xin và đúng khóa (`SSHCertificate.covers`); thiếu thì từ chối với thông điệp "quyền có thể vừa thay đổi".
- 409 "quyền truy cập vừa thay đổi trong lúc cấp chứng chỉ": xin lại. Audit ghi lỗi thì CA thu hồi serial vừa cấp (fail-closed).
- `KeyID` luôn `<preferred_username>@<device-id>`.
- Khóa phần mềm: CA giới hạn TTL (`software_key_ttl`, ví dụ 1 giờ) và loại principal prod; thiết bị khai Secure Enclave mà chưa attested cũng bị đối xử như vậy.
- Xuất khóa tạm bị vô hiệu khi khóa thiết bị là Secure Enclave (không xuất được, và khóa tạm phần mềm đi cùng khóa SE sẽ bị CA coi là phần cứng nới TTL hoặc prod). Khóa riêng không đi qua share sheet. known_hosts chỉ xuất khi mẫu host cụ thể và fingerprint Host CA khớp bản ghim.
- Chứng chỉ chỉ giữ trong bộ nhớ, không ghi đĩa.

---

### 5.15 Terminal SSH nhúng trên iOS và xác minh host certificate

Nút "Kết nối" mở phiên SSH ngay trong app (SwiftNIO SSH vendor + SwiftTerm), xác thực duy nhất bằng `publickey` với cert người dùng, ký bằng khóa thiết bị.

Điểm vào: `AppModel.prepareTerminal` rồi `TerminalScreen` (`apple/ios/Sources/SSHTrust/TerminalScreen.swift`), phiên ở `SSHClientSession` (`apple/ios/SSHTrustTerminal/Sources/SSHTrustTerminal/SSHClientSession.swift`).

```mermaid
sequenceDiagram
  participant U as Người dùng
  participant APP as App iOS
  participant CA as CA server
  participant S as sshd
  U->>APP: Bấm Kết nối ở màn chi tiết chứng chỉ
  APP->>APP: Kiểm host_pattern có và cụ thể, address hợp lệ, trước khi xin cert
  APP->>CA: Xin hoặc dùng lại cert theo 5.14
  CA-->>APP: cert người dùng và host_ca
  APP->>APP: TerminalHostTrust - ghim Host CA lần đầu theo CA URL hoặc host_ca_fingerprint cấp sẵn
  APP->>S: TCP tới address, hoặc hostname nếu không có address, port
  S->>APP: Bắt tay SSH, trình chứng chỉ host ecdsa-sha2-nistp256-cert
  APP->>APP: HostKeyVerifier - hostname thuộc host_pattern
  APP->>APP: Đúng Host CA đã ghim ký, chữ ký hợp lệ, loại host, còn hạn, principals chứa hostname
  alt xác minh host thất bại
    APP-->>U: Lỗi tiếng Việt, đóng phiên, không có nút bỏ qua
  else đạt
    APP->>APP: KeyBridge kiểm khóa và principal rồi gọi ký
    APP->>U: Face ID khi ký userauth, event loop riêng chờ
    APP->>S: userauth publickey bằng cert người dùng
    S-->>APP: Chấp nhận, mở kênh session
    APP->>S: pty-req xterm-256color, shell, window-change
  end
  U->>APP: Đưa app xuống nền
  APP->>S: Đóng phiên, che màn terminal
```

Mã nguồn: `apple/ios/SSHTrustTerminal/Sources/SSHTrustTerminal/HostKeyVerifier.swift`, `apple/ios/SSHTrustTerminal/Sources/SSHTrustTerminal/KeyBridge.swift`, `apple/ios/SSHTrustTerminal/Sources/SSHTrustTerminal/SSHClientSession.swift`, `apple/ios/SSHTrustTerminal/Sources/SSHTrustTerminal/HostPatternMatcher.swift`, `apple/ios/Vendor/swift-nio-ssh/SSHTRUST-PATCH.md`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/Terminal.swift`.

Nhánh lỗi và luật an toàn:

- Fail-closed, không chế độ nới: client chỉ thương lượng `ecdsa-sha2-nistp256-cert-v01@openssh.com`; máy chủ không có cert host P-256 thì thương lượng thất bại. Không password, không keyboard-interactive, không khóa trần.
- Principals rỗng KHÔNG nghĩa "mọi host"; so hostname ASCII không phân biệt hoa thường (chống KELVIN SIGN U+212A). Kiểm hostname dùng `hostname`, KHÔNG dùng `address`; `address` không hợp lệ bị từ chối trước khi nối.
- Mẫu host `*` hoặc chỉ ký tự đại diện bị từ chối; không rơi về `*`.
- Đổi khóa Host CA so với bản ghim thì từ chối; Cài đặt có "Xóa ghim host CA".
- App xuống nền ĐÓNG phiên (quyết định có chủ đích); hủy Face ID thì đóng phiên không treo; hẹn giờ 30 giây cho kết nối + xác minh, 30 giây cho xác thực, thời gian chờ Face ID không tính.
- Máy chủ không được mở kênh vào app (forwarding, agent, X11 bị từ chối); OSC 52 và 8 bị bỏ qua.
- Hạn chế đã biết: `HostKeyVerifier` chưa tải và kiểm KRL của Host CA, nên host cert đã bị thu hồi vẫn được iOS chấp nhận tới hết `host_ttl` (docs/vi/dev/keys.md mục 10); xem 5.17.
- Chưa kiểm chứng trên iPhone thật theo checklist ở `apple/ios/README.md`; có `swift test` và test tích hợp với sshd cục bộ.

---

### 5.16 App macOS (menu bar): giao diện của CLI sshtrust

Ở chế độ mặc định ("nhẹ"), app macOS không giữ khóa hay token: mọi việc gọi CLI Go `sshtrust` với `--ca <profile>` đặt SAU lệnh con. Khóa nằm ở Keychain hoặc Secure Enclave của CLI (binary phụ `sshtrust-se`).

Điểm vào: `apple/macos/Sources/SSHTrust/SSHTrustApp.swift` -> `AppModel` (`apple/macos/Sources/SSHTrustMacCore/AppModel.swift`) -> `CLIBackend`.

```mermaid
sequenceDiagram
  participant U as Người dùng
  participant APP as App macOS
  participant C as CLI sshtrust
  participant KC as Keycloak
  participant CA as CA server
  participant S as sshd
  U->>APP: Mở app, icon trên menu bar
  APP->>C: sshtrust status --json --ca profile
  C-->>APP: logged_in, device_id, key_protection, issuer, devices
  U->>APP: Bấm Đăng nhập
  APP->>C: sshtrust login --ca profile, timeout 300 giây
  C->>CA: GET /v1/client-config platform=desktop
  C->>KC: OIDC PKCE trên trình duyệt, gửi acr_values nếu CA có required_acr
  KC-->>C: Token lưu Keychain hoặc file 0600
  U->>APP: Đăng ký thiết bị
  APP->>C: sshtrust enroll --name tên --json
  C->>CA: POST /v1/devices kèm PoP, khóa Secure Enclave qua sshtrust-se nếu có
  CA-->>C: Thiết bị pending
  loop mỗi 5 giây khi pending
    APP->>C: sshtrust status --json
  end
  U->>APP: Chọn account@server
  APP->>C: sshtrust servers --json --refresh
  APP->>APP: Mở Terminal chạy sshtrust ssh account@server --ca profile
  C->>CA: POST /v1/ssh/sign rồi nạp cert vào ssh-agent
  C->>S: ssh với StrictHostKeyChecking và known_hosts của sshtrust
```

Mã nguồn: `apple/macos/Sources/SSHTrustMacCore/CLIBackend.swift`, `apple/macos/Sources/SSHTrustMacCore/CLIRunner.swift`, `apple/macos/Sources/SSHTrustMacCore/Onboarding.swift`, `apple/macos/Sources/SSHTrustMacCore/Profiles.swift`, `apple/macos/Sources/sshtrust-se/main.swift`, `apple/macos/Sources/SSHTrustSEHelper/SEHelper.swift`, `cmd/sshtrust/`, `apple/README.md`.

Nhánh lỗi và luật an toàn:

- App tìm binary theo thứ tự `SSHTRUST_BIN`, `Contents/Helpers/sshtrust`, `/usr/local/bin`, `/opt/homebrew/bin`, `~/.local/bin`, `~/go/bin`; thiếu thì báo lỗi hướng dẫn dựng lại bằng `build-app.sh`. Bản dựng từ Xcode (`project.yml`) chưa gói `sshtrust`.
- stderr CLI dạng `lỗi: ...`; chứa "cần đăng nhập" thì thành `CAError.loginRequired`, UI về màn đăng nhập.
- Một máy là một thiết bị ở mỗi CA dù bấm trên app hay gõ lệnh CLI.
- Các tham số `issuer`, `client_id`, `host_pattern` do bản cũ ghi vào `config.json` bị xóa khi app ghi và bị bỏ qua khi đọc; luôn lấy từ CA.
- `sshtrust-se` giao thức cố định, không shell: `available`, `pubkey`, `sign`, `delete`; mã thoát 2 = hủy xác thực, 3 = không có Secure Enclave hoặc thiếu sinh trắc học; chỉ ký đúng miền thông điệp (PoP cho `device`, userauth cho `user`), ngoài miền thì từ chối không chạm Secure Enclave.
- Đường mã cũ `LiveBackend`/`Connector`/`SSHAgent` (app tự giữ khóa, phục vụ ssh-agent riêng qua `<StateDir>/run/agent.sock`) còn trong repo cho test, app không khởi tạo; `Connector` từ chối kết nối khi không có KRL Host CA (5.17).
- Chưa có màn Admin trong app macOS; chưa notarize; App Attest chưa có.
- Hộp Touch ID thật và chạy GUI với stack dev chưa kiểm chứng (theo `apple/README.md`).

---

### 5.17 Tin cậy host trên các client: Host CA, @cert-authority và KRL

Client tin host certificate qua dòng `@cert-authority <host_pattern> <Host CA>` trong known_hosts do sshtrust quản lý, và (CLI Go) kiểm KRL Host CA để loại host cert đã thu hồi. Mỗi client làm khác nhau.

Điểm vào: `sshtrust cert`, `sshtrust ssh`, `sshtrust sync-config` (`cmd/sshtrust/hostca.go`, `internal/agent/knownhosts.go`, `internal/agent/krl_host.go`); iOS `TerminalHostTrust`; macOS qua CLI.

```mermaid
sequenceDiagram
  participant C as CLI sshtrust
  participant APP as App iOS
  participant CA as CA server
  participant S as sshd
  C->>CA: GET /v1/client-config - host_pattern
  C->>CA: POST /v1/ssh/sign - nhận host_ca
  C->>C: SyncKnownHosts ghi dòng @cert-authority host_pattern Host CA, ghi nguyên tử, không qua symlink
  C->>CA: GET /v1/krl/host công khai, cache 5 phút phía client, chống lùi krl_version
  C->>C: Lưu host_krl và host_krl.json 0600
  C->>S: ssh với StrictHostKeyChecking=yes, UserKnownHostsFile của sshtrust, GlobalKnownHostsFile=none, RevokedHostKeys
  S-->>C: Cert host, ssh kiểm CA, principal, hạn, KRL
  APP->>CA: Cert người dùng kèm host_ca trong phản hồi sign
  APP->>APP: Ghim Host CA lần đầu, TOFU theo CA URL hoặc host_ca_fingerprint cấp sẵn
  APP->>S: HostKeyVerifier kiểm cert host
  Note over APP,S: iOS chưa tải KRL Host CA, cert host đã thu hồi vẫn được chấp nhận tới hết host_ttl
```

Mã nguồn: `internal/agent/knownhosts.go`, `internal/agent/hostca_state.go`, `internal/agent/krl_host.go`, `cmd/sshtrust/hostca.go`, `cmd/sshtrust/cmd_ssh.go` (dòng gọi `hostKRL.Refresh`), `cmd/sshtrust/cmd_syncconfig.go`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/Terminal.swift`, `apple/macos/Sources/SSHTrustMacCore/Connector.swift`, `apple/macos/Sources/SSHTrustMacCore/HostTrust.swift`, `docs/vi/dev/keys.md` mục 9 và 10.

Nhánh lỗi và luật an toàn:

- Không biết `host_pattern` thì CLI từ chối kết nối, không TOFU. Không bao giờ dùng `*` làm mặc định (`@cert-authority *` tin Host CA cho mọi host).
- CLI: host khớp `host_pattern` chỉ tin known_hosts của sshtrust (`GlobalKnownHostsFile=none`), nên khóa trần hay `@cert-authority` của người dùng không thay được cert. known_hosts là symlink, thư mục, hay nằm trong `~/.ssh` thật thì từ chối.
- KRL Host CA: tải lỗi thì dùng bản đã lưu kèm cảnh báo (cảnh báo mạnh sau 24 giờ); `krl_version` nhỏ hơn mốc đã lưu bị từ chối.
- Khoảng hở đã chấp nhận: khóa host trần đã TOFU trong `~/.ssh/known_hosts` vô hiệu thu hồi theo serial (R3); client gỡ Host CA theo câu trả lời KÝ nếu CA ngừng công bố (R6-03).
- App macOS đường cũ (Connector) fail-closed khi chưa có KRL; đường mặc định qua CLI dùng KRL của CLI.
- iOS: chưa kiểm KRL (rủi ro đã chấp nhận, nên đặt `host_ttl` ngắn nếu dùng iOS cho host nhạy cảm).

---

### 5.18 Nhiều CA (profile) trên một client

Một máy dùng nhiều CA cùng lúc; mỗi CA là một profile với token, khóa, cert, cache, Host CA riêng. Đã cài cho CLI, app macOS, app iOS (tài liệu `docs/vi/dev/plans/multi-ca.md` còn ghi dạng kế hoạch).

Điểm vào: `sshtrust ca add <url> [--name N]`, `sshtrust ca list|default|remove`, cờ `--ca`; iOS Cài đặt > Các CA (`CAHub`); macOS Cài đặt > Thêm CA gọi CLI.

```mermaid
sequenceDiagram
  participant U as Người dùng
  participant C as CLI sshtrust
  participant CA as CA server
  participant KC as Keycloak
  U->>C: sshtrust ca add https://trust.example --name prod
  C->>CA: GET /v1/client-config
  CA-->>C: issuer, client_id, host_pattern
  C->>C: Kiểm host_pattern không chồng với profile khác
  C->>C: Ghi profiles.json và thư mục profiles/prod
  U->>C: sshtrust login --ca prod
  C->>KC: OIDC của CA prod, token lưu theo profile
  U->>C: sshtrust enroll --ca prod
  C->>CA: POST /v1/devices với khóa riêng của profile
  U->>C: sshtrust servers
  par mỗi profile
    C->>CA: GET /v1/servers của từng CA
  end
  C-->>U: Bảng gộp, cột CA
  U->>C: sshtrust ssh --ca prod sshd-1
  C->>CA: POST /v1/ssh/sign đúng CA của server
```

Mã nguồn: `cmd/sshtrust/cmd_ca.go`, `cmd/sshtrust/profiles.go`, `cmd/sshtrust/migrate.go`, `apple/macos/Sources/SSHTrustMacCore/Profiles.swift`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/CAHub.swift`, `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/CAProfile.swift`, `docs/vi/dev/plans/multi-ca.md`.

Nhánh lỗi và luật an toàn:

- Cô lập: token và khóa của profile A không bao giờ gửi tới CA B; mỗi CA enroll riêng với khóa riêng.
- Hai CA có `host_pattern` chồng nhau bị từ chối (`ca add` không thêm, `sync-config` dừng), không ghi `@cert-authority` cho phần chồng.
- Một CA lỗi mạng khi liệt kê thì báo rồi bỏ qua; lệnh ghi (`login`, `enroll`, `cert`) luôn nhắm đúng một profile.
- `--ca` phải đứng SAU lệnh con (CLI từ chối đứng trước, mã 2).
- Lệnh nhắm một CA chọn theo `--ca`, `SSHTRUST_CA`, `SSHTRUST_CA_URL` (chỉ chọn profile có sẵn, không tạo), rồi mặc định; nhiều CA mà không chọn được thì báo lỗi liệt kê.
- `ca remove` thu hồi thiết bị ở CA rồi xóa profile; `--local` chỉ xóa cục bộ. Trạng thái một-CA cũ tự di trú vào `profiles/<tên>/` ở lần chạy đầu.
- iOS: đổi địa chỉ một CA xóa khóa và token của CA cũ; profile do MDM cấp (`ca_urls`) không đổi tên, đổi URL hay xóa được.

---

### 5.19 Gateway ghi phiên cho prod (DỰ KIẾN, CHƯA CÀI)

Trạng thái: `gateway/` chỉ có `README.md`, không có mã. Chưa có ghi phiên nào cho prod và chưa có cơ chế ép phiên prod đi qua gateway. Sơ đồ dưới là luồng DỰ KIẾN theo mục "Hướng đề xuất" của `gateway/README.md`; các chi tiết chưa chốt trong tài liệu được ghi ở mục lỗi.

Điểm vào (dự kiến): `ssh -J gateway.evg.internal prod-host`.

```mermaid
sequenceDiagram
  participant U as Người dùng
  participant GW as Gateway - DỰ KIẾN
  participant CA as CA server
  participant S as Server prod
  U->>GW: ssh -J gateway, cert người dùng SSHTrust
  GW->>GW: Kiểm cert bằng User CA, KeyID và serial
  GW->>CA: Xin cert ngắn hạn cho gateway, principal theo người dùng - cơ chế chưa chốt
  CA-->>GW: Cert gateway
  GW->>S: Mở phiên tới đích bằng cert của gateway, source-address là IP gateway
  S->>S: Chấp nhận khi source-address khớp
  GW->>GW: Tee PTY ghi asciicast v2
  GW->>GW: Lưu object storage, chỉ mục theo KeyID và serial
  alt không ghi được phiên
    GW-->>U: Từ chối, fail-closed
  end
```

Mã nguồn: `gateway/README.md` (chỉ tài liệu). Phần plumbing có sẵn: `UserCertRequest.SourceAddress` trong `internal/ca/vault.go` (đặt `critical_options.source-address`); không có chỗ nào trong `internal/policy` hoặc `internal/server` gán trường này.

Nhánh lỗi và luật an toàn (theo tài liệu, chưa kiểm bằng mã):

- Điều kiện chặn trước khi mở prod nếu yêu cầu ghi phiên còn hiệu lực.
- Việc cần làm: (1) gateway fail-closed khi không ghi được phiên; (2) luật policy gán `source-address` = IP gateway cho principal `prod-*`, nằm trong `internal/policy` và có test; (3) test cho cả hai.
- Chưa chốt: gateway tự viết bằng `golang.org/x/crypto/ssh` hay đánh giá Teleport/Warpgate; cách gateway xác thực với CA để lấy cert cho người dùng.
- Agent `gateway-dev` được định nghĩa trong CLAUDE.md nhưng chưa có thư mục mã.

---

### 5.20 Agent client: cấp quyền vĩnh viễn và theo yêu cầu (DỰ KIẾN, CHƯA CÀI)

Trạng thái: `docs/vi/dev/plans/agent-clients.md` là kế hoạch ("chưa triển khai", khảo sát trên commit `499d17c`). Kiểm bằng grep toàn repo: chỉ có tài liệu này, một dòng ở `docs/vi/dev/keys.md` (mục 3, tham chiếu kế hoạch) và commit tài liệu `7d6f995`; KHÔNG có migration `agent_clients`, `access_requests`, `internal/telegram`, route `/v1/agent/*`, `/v1/admin/agents`, `/v1/admin/access-requests`, hay lệnh `sshtrust agent`. Luồng dưới đây là DỰ KIẾN theo mục 5 và 6 của kế hoạch.

Điểm vào (dự kiến): `sshtrust agent request|status|cert|ssh` (client credentials của service account), portal trang Agents và hàng đợi Access requests.

```mermaid
sequenceDiagram
  participant C as Agent client - DỰ KIẾN
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  participant ADM as Admin portal
  participant U as Quản trị viên
  C->>KC: client credentials, token service account của agent
  C->>CA: POST /v1/agent/access-requests server, account, reason, seconds
  CA->>CA: agentOnly - agent active, env trong allowed_envs, giới hạn pending
  CA->>DB: Tạo access_request pending, audit
  CA-->>C: 201 pending
  C->>CA: GET /v1/agent/access-requests/:id?wait=25
  U->>ADM: Mở hàng đợi Access requests
  ADM->>CA: GET /v1/admin/access-requests?status=pending
  U->>ADM: Duyệt once hoặc window, đăng nhập mới theo 5.2
  ADM->>CA: POST /v1/admin/access-requests/:id/approve mode, seconds
  CA->>DB: Một giao dịch - pending thành approved, tạo grant agent, audit
  CA-->>C: approved
  C->>CA: POST /v1/agent/ssh/sign kèm PoP SignMessage
  CA->>DB: Nếu once - ClaimSingleUse trước khi ký
  CA-->>C: Cert ngắn hạn, KeyID service-account-client@device
  Note over CA,DB: ssh.login đã xác minh khớp serial thì request consumed và thu hồi serial
```

Mã nguồn: `docs/vi/dev/plans/agent-clients.md` (chưa có mã). Bằng chứng chưa cài: `migrations/` dừng ở `0018_servers_address.sql`; `internal/` không có `telegram`.

Nhánh lỗi và luật an toàn (theo kế hoạch):

- Chặn chéo danh tính: token agent không dùng được route node hoặc host; token node không dùng route agent (K2).
- Agent không nhận principal từ nhóm Keycloak; chỉ từ grant `subject_type=agent`.
- Principal nhạy cảm (prod, root) thay bước MFA bằng phê duyệt của admin qua portal (đăng nhập mới); duyệt Telegram không áp cho principal nhạy cảm (K4).
- Khóa phần mềm: mặc định không vào prod, cờ `allow_software_key` theo agent (O2 còn mở).
- Hạn chế đã ghi: `once` không cắt phiên đã mở, phụ thuộc độ trễ ship event của node.
- Câu hỏi mở O1 đến O5 chưa quyết định (agent vào prod, `allow_software_key`, ghim `service_account_sub`, `approvers`, kênh thông báo khác).
- Số hiệu migration trong kế hoạch (`0006_agent_clients.sql`) đã lỗi thời: `0006` đã là `install_sessions`, số trống tiếp theo là `0019`. Mô tả `grants_subject_type_check IN ('user','group')` (K3) cũng đã cũ: hiện có `role`, `device`, `everyone` (migrations 0008, 0014, 0015).

---

### 5.21 Duyệt qua Telegram (DỰ KIẾN, CHƯA CÀI)

Trạng thái: chưa cài, cùng kế hoạch với 5.20 (mục 7 của `docs/vi/dev/plans/agent-clients.md`). `TG` là participant bổ sung ngoài bảng alias chung.

Điểm vào (dự kiến): nút "Liên kết Telegram" trên portal, rồi DM từ bot khi có access request.

```mermaid
sequenceDiagram
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant TG as Telegram bot - DỰ KIẾN
  participant CA as CA server
  participant DB as Registry
  U->>ADM: Bấm Liên kết Telegram, đăng nhập mới theo 5.2
  ADM->>CA: POST /v1/admin/telegram/link-code
  CA->>DB: Lưu sha256 của mã, hạn 5 phút
  CA-->>ADM: Mã dùng một lần
  U->>TG: Gửi /link mã cho bot trong DM
  TG->>CA: Update qua poll getUpdates hoặc webhook
  CA->>DB: Gắn from.id với username admin của mã
  Note over CA,TG: Có access request pending cho env dev hoặc staging
  CA->>TG: DM từng approver, nút 1 lần, 15 phút, 1 giờ, Từ chối
  U->>TG: Bấm nút
  TG->>CA: callback_data gồm request_id và nonce
  CA->>CA: Kiểm from.id, danh sách approvers, request pending, env cho phép, account không nhạy cảm
  alt hợp lệ
    CA->>DB: Gọi cùng hàm duyệt của portal, một giao dịch
    CA->>TG: Sửa tin nhắn thành trạng thái cuối
  else prod, root hoặc nhạy cảm
    CA->>TG: Trả lời hãy duyệt trên portal kèm link, không cấp gì
  end
```

Mã nguồn: `docs/vi/dev/plans/agent-clients.md` mục 3 (bảng `admin_telegram`, `telegram_link_codes`, `telegram_notifications`, `telegram_state`), mục 7 (luồng, cấu hình). Không có mã.

Nhánh lỗi và luật an toàn (theo kế hoạch):

- `telegram.approvers` kiểm lại mỗi lần bấm vì CA không có token admin để hỏi Keycloak; gỡ khỏi danh sách hoặc `DELETE /v1/admin/telegram` là thu hồi ngay; liên kết hết hạn sau `telegram.link_ttl` (mặc định 30 ngày).
- `callback_data` chỉ chứa `request_id` + `nonce` lưu DB; webhook bảo vệ bằng `X-Telegram-Bot-Api-Secret-Token`, so sánh hằng thời gian; poller chọn một replica bằng advisory lock PostgreSQL.
- Nội dung `reason` là dữ liệu không tin cậy: escape, cắt độ dài, đặt trong khối code.
- Gửi Telegram lỗi: request vẫn `pending` và duyệt được trên portal; audit lỗi thì không cấp (rollback giao dịch).
- Telegram không gọi được Keycloak Admin API (không có token admin).
- Mất tài khoản Telegram của approver là mất lớp duyệt; giảm nhẹ bằng `approve_envs`, `max_window`, không áp cho nhạy cảm.

---

## Chỗ mã khác tài liệu hiện có

Các điểm sau đã đối chiếu mã với tài liệu trong repo (không sửa file nào):

1. `README.md` (mục "Quản lý server... Tự tạo client Keycloak cho node"): ghi "Tám thao tác nguy hiểm", nhưng `internal/server/reauth.go` (`AdminReauthOps`) và `web/admin/src/lib/dangerous.ts` liệt kê 17 (thêm xác nhận phần cứng, xóa hẳn thiết bị, gắn `node_client`, đổi hostname, thêm và gỡ `host_allow`, thêm thành viên nhóm, thêm tag, thêm account). `web/admin/README.md` đã đúng 17.
2. `README.md` (mục "Quyết định đã chốt", dòng thu hồi chứng chỉ host): ghi "Phía client chưa dùng KRL này (CLI và app chưa tải...)". Mã: CLI Go đã dùng (`cmd/sshtrust/cmd_ssh.go` gọi `a.hostKRL.Refresh`, `cmd/sshtrust/cmd_syncconfig.go` truyền `RevokedHostKeys`, `internal/agent/krl_host.go`); `docs/vi/dev/keys.md` mục 9 mô tả đúng ("đã cài"). Còn thiếu thật: app iOS (`HostKeyVerifier` không kiểm KRL); app macOS đường `Connector` cũ fail-closed khi không có KRL.
3. `web/admin/README.md`: bảng "Màn hình" không có trang `/host-allow` (menu "Host cert", `HostAllowPage.tsx`, route trong `App.tsx`, endpoint `GET/POST/DELETE /v1/admin/host-allow` có trong openapi). Cũng không có mục nào về `host-allow` ở phần mô tả.
4. `apple/README.md` mục "Việc tiếp theo": ghi App iOS "Còn: terminal nhúng (SwiftNIO SSH + SwiftTerm)", nhưng `apple/ios/SSHTrustTerminal` (`SSHClientSession`, `HostKeyVerifier`, `KeyBridge`) và `apple/ios/README.md` đã có terminal nhúng. Mục "Cấu trúc" của `apple/README.md` cũng chưa liệt kê `BoundTokenStore.swift`, `HTTPGuard.swift`, `CryptoKitSigningKey.swift`, `EphemeralKey.swift`, `UserAuthRequest.swift`.
5. Step-up MFA ở client Swift: commit `621f0b1` và API 0.15.0 làm CLI Go đọc `required_acr` và gửi `acr_values` (`cmd/sshtrust/main.go`, `internal/agent/login.go`). Mã Swift thì không: `ClientDiscovery` (iOS) chỉ có `issuer`, `client_id`, `host_pattern`; `LiveBackend.login()` gọi `oidc.login(browser:)` không truyền `acrValues`, dù `OIDCClient.login` có tham số. App macOS mặc định đi qua CLI nên được hưởng; app iOS và đường `LiveBackend` của macOS thì không. `apple/README.md` và `apple/ios/README.md` không nhắc việc này.
6. `docs/vi/dev/plans/multi-ca.md` viết như kế hoạch, nhưng đã cài cho CLI (`cmd/sshtrust/cmd_ca.go`, `profiles.go`), macOS (`Profiles.swift`) và iOS (`CAHub.swift`, `CAProfile.swift`); xem các commit `e315866`, `391a2b2`, `e3e8871`, `f700ec5`.
7. `docs/vi/dev/plans/agent-clients.md`: số migration `0006_agent_clients.sql` đã trùng (`0006_install_sessions.sql`; số trống tiếp theo `0019`); K3 mô tả CHECK `('user','group')` đã cũ (nay có `role`, `device`, `everyone`); K12 liệt kê trang portal "Servers, Grants, Users, Devices, Certs, Audit" thiếu Nhóm server và Host cert.
8. `gateway/README.md` đúng với mã (chưa có mã), nhưng `internal/ca/vault.go` đã có `UserCertRequest.SourceAddress`; chỉ thiếu luật gán trong `internal/policy`. Tài liệu chưa nhắc phần plumbing này.
9. `docs/vi/dev/plans/agent-clients.md` và portal: `useDangerous` dùng `features.reauth_max_age_seconds` từ `GET /v1/admin/features`; header `WWW-Authenticate` của CA (RFC 9470) có gửi nhưng portal chỉ đọc `code` trong body; tài liệu nói "WWW-Authenticate challenge" nên cần hiểu là phía CA gửi, phía portal không dùng.

---

## Bảng tra cứu portal, app và kế hoạch

### (a) Trang portal, thao tác, endpoint và yêu cầu đăng nhập gần đây

"Đăng nhập gần đây" = token client nâng quyền (`sshtrust-admin-elevated`) với `auth_time` không quá `admin_reauth_max_age` (mặc định 5 phút); khi không cấu hình client nâng quyền thì chỉ cần `auth_time` mới của token thường. Mọi `/v1/admin/*` đều yêu cầu nhóm admin và token của client admin portal.

| Trang portal (đường dẫn) | Thao tác | Endpoint | Đăng nhập gần đây |
| --- | --- | --- | --- |
| Servers `/servers` | Danh sách, lọc env, tag | `GET /v1/admin/servers`, `GET /v1/admin/tags`, `GET /v1/admin/server-groups` | Không |
| Servers | Tạo server (không provision, không node_client) | `POST /v1/admin/servers` | Không |
| Servers | Tạo server có `provision_node_client=true` | `POST /v1/admin/servers` | Có (`opProvisionNodeClient`) |
| Servers | Tạo server gắn `node_client` có sẵn khi `host_allow` bật | `POST /v1/admin/servers` | Có (`opAttachNodeClient`) |
| Server `/servers/:id` | Xem, xem quyền của server | `GET /v1/admin/servers/{id}`, `GET /v1/admin/grants?server_id=` | Không |
| Server `/servers/:id` | Sửa giữ nguyên node_client, env, bớt account | `PUT /v1/admin/servers/{id}` | Không |
| Server `/servers/:id` | Đổi `node_client`, đổi `env`, thêm account, đổi hostname (có node và host_allow) | `PUT /v1/admin/servers/{id}` | Có (có điều kiện) |
| Server `/servers/:id` | Xóa server | `DELETE /v1/admin/servers/{id}` | Có (`opDeleteServer`) |
| Server `/servers/:id` | Tạo lệnh cài node một lần | `POST /v1/admin/servers/{id}/install-sessions` | Có |
| Server `/servers/:id` | Xoay secret client node | `POST /v1/admin/servers/{id}/node-client/rotate-secret` | Có |
| Server `/servers/:id` | Đặt tag (chỉ gỡ, hoặc có thêm tag mới) | `PUT /v1/admin/servers/{id}/tags` | Chỉ khi có tag mới |
| Nhóm server `/server-groups` | Danh sách, tạo, đổi tên, xóa | `GET/POST /v1/admin/server-groups`, `GET/PUT/DELETE /v1/admin/server-groups/{id}` | Không |
| Nhóm server `/server-groups/:id` | Thêm server vào nhóm | `POST /v1/admin/server-groups/{id}/members` | Có |
| Nhóm server `/server-groups/:id` | Bỏ server khỏi nhóm | `DELETE /v1/admin/server-groups/{id}/members/{server_id}` | Không |
| Quyền `/grants` | Xem, lọc, phân trang | `GET /v1/admin/grants`, `GET /v1/admin/users`, `GET /v1/admin/directory/users`, `GET /v1/admin/devices` | Không |
| Quyền `/grants` | Tạo grant (mọi loại) | `POST /v1/admin/grants` | Có (`opCreateGrant`) |
| Quyền `/grants` | Xóa grant | `DELETE /v1/admin/grants/{id}` | Không |
| Người dùng `/users`, `/users/:username` | Xem, xem quyền hiệu lực | `GET /v1/admin/users`, `GET /v1/admin/users/{username}/access` | Không |
| Người dùng | Thu hồi người dùng | `POST /v1/admin/users/{sub}/revoke` | Không |
| Thiết bị `/devices` | Danh sách, lọc | `GET /v1/admin/devices` | Không |
| Thiết bị | Duyệt | `POST /v1/admin/devices/{id}/approve` | Có (`opApproveDevice`) |
| Thiết bị | Xác nhận phần cứng thủ công | `POST /v1/admin/devices/{id}/attest` | Có (`opAttestDevice`) |
| Thiết bị | Gỡ xác nhận | `DELETE /v1/admin/devices/{id}/attest` | Không |
| Thiết bị | Thu hồi | `POST /v1/devices/{id}/revoke` (admin qua client portal) | Không |
| Thiết bị | Xóa hẳn | `DELETE /v1/admin/devices/{id}` | Có (`opDeleteDevice`) |
| Chứng chỉ `/certs` | Cert đã cấp, lọc user, server, đang hiệu lực, phân trang | `GET /v1/admin/certs` | Không |
| Host cert `/host-allow` | Xem mẫu | `GET /v1/admin/host-allow` | Không |
| Host cert `/host-allow` | Thêm mẫu | `POST /v1/admin/host-allow` | Có (`opAddHostAllow`) |
| Host cert `/host-allow` | Gỡ mẫu | `DELETE /v1/admin/host-allow?pattern=` | Có (`opRemoveHostAllow`) |
| Log truy cập `/audit` | Lọc, phân trang con trỏ, xuất CSV | `GET /v1/admin/audit` (`format=csv`) | Không |
| Mọi trang | Tải cờ tính năng | `GET /v1/admin/features` | Không |

Ghi chú: portal chỉ gọi 25 đường dẫn `/v1/admin/*` (cộng `POST /v1/devices/{id}/revoke`); tất cả đều có trong `api/openapi.yaml` (0.15.0).

### (b) Trạng thái từng thành phần

| Thành phần | Trạng thái | Bằng chứng (đường dẫn) |
| --- | --- | --- |
| Admin portal: đăng nhập PKCE, client riêng | Đã cài | `web/admin/src/auth/AuthProvider.tsx`, `web/admin/src/config.ts` |
| Admin portal: token nâng quyền (popup), retry `reauth_required` | Đã cài | `web/admin/src/lib/elevated.ts`, `reauthFlow.ts`, `useDangerous.tsx`, `src/api/client.ts` |
| Admin portal: 10 trang (Servers, Server, Nhóm server x2, Quyền, Người dùng x2, Thiết bị, Chứng chỉ, Host cert, Audit) | Đã cài | `web/admin/src/pages/*.tsx`, `web/admin/src/App.tsx` |
| Admin portal: trang Agents, hàng đợi Access requests, liên kết Telegram | Chưa cài | không có trong `web/admin/src/pages`; kế hoạch ở `docs/vi/dev/plans/agent-clients.md` |
| SSHTrustKit (Swift package): OIDC PKCE, CAClient, PoP, KeyStore (phần mềm, Secure Enclave), TokenStore, SSHCertificate | Đã cài | `apple/SSHTrustKit/Sources/SSHTrustKit/*.swift`, test `apple/SSHTrustKit/Tests` |
| PoP khớp test vector Go | Đã cài, đã kiểm | `apple/SSHTrustKit/Tests/SSHTrustKitTests/PoPVectorTests.swift`, `Resources/pop_vectors.json` giống `internal/api/testdata/pop_vectors.json` |
| App iOS (SwiftUI): đăng nhập, enroll, server, xin cert, nhật ký, cài đặt | Đã cài (chỉ nội bộ, chưa chạy thử trên iPhone thật) | `apple/ios/Sources/SSHTrust`, `apple/ios/SSHTrustiOSCore` |
| App iOS: terminal nhúng, xác minh host cert | Đã cài; chưa kiểm KRL Host CA | `apple/ios/SSHTrustTerminal`, `apple/ios/Vendor/swift-nio-ssh` |
| App iOS: chế độ tương thích xuất khóa tạm | Đã cài (mặc định tắt, chỉ khóa phần mềm) | `apple/ios/SSHTrustiOSCore/Sources/SSHTrustiOSCore/CertExport.swift` |
| App iOS: Secure Enclave | Đã cài; chưa kiểm trên máy thật | `apple/SSHTrustKit/Sources/SSHTrustKit/SecureEnclaveKeyStore.swift` |
| App iOS/macOS: App Attest | Chưa cài (cần Apple Developer trả phí); `attestation` luôn nil | `apple/README.md`, `mobile/ios/README.md` |
| App iOS/macOS: gửi `acr_values` theo `required_acr` | Chưa cài (CLI Go đã có) | `apple/ios/SSHTrustiOSCore/.../ClientDiscovery.swift` thiếu trường, `LiveBackend.login` không truyền acr |
| App macOS (menu bar), chế độ nhẹ qua CLI | Đã cài | `apple/macos/Sources/SSHTrustMacCore/CLIBackend.swift`, `apple/macos/Sources/SSHTrust` |
| App macOS: `sshtrust-se` (Secure Enclave cho CLI) | Đã cài | `apple/macos/Sources/sshtrust-se`, `apple/macos/Sources/SSHTrustSEHelper` |
| App macOS: màn Admin, notarize, chế độ tương thích | Chưa cài | `apple/README.md` mục "Việc tiếp theo" |
| Nhiều CA (profile): CLI, macOS, iOS | Đã cài | `cmd/sshtrust/cmd_ca.go`, `apple/macos/.../Profiles.swift`, `apple/ios/.../CAHub.swift` |
| KRL Host CA phía client: CLI | Đã cài | `internal/agent/krl_host.go`, `cmd/sshtrust/cmd_ssh.go` |
| KRL Host CA phía client: iOS | Chưa cài | `docs/vi/dev/keys.md` mục 10; `HostKeyVerifier.swift` không tải KRL |
| KRL Host CA phía client: macOS đường cũ | Một phần (fail-closed, từ chối khi chưa có KRL) | `apple/macos/Sources/SSHTrustMacCore/Connector.swift` |
| `mobile/ios` | Chỉ tài liệu; app thực nằm ở `apple/ios` | `mobile/ios/README.md` (không có mã) |
| `mobile/android` | Chưa cài (chỉ tài liệu thiết kế, không có mã) | `mobile/android/README.md` |
| Gateway ghi phiên | Chưa cài (chỉ README) | `gateway/README.md`, `gateway/` không có file mã |
| Luật policy `source-address` cho principal `prod-*` | Chưa cài (plumbing một phần ở `UserCertRequest.SourceAddress`) | `internal/ca/vault.go`; không có trong `internal/policy` |
| Agent client (vĩnh viễn, theo yêu cầu) | Chưa cài | `docs/vi/dev/plans/agent-clients.md`; `migrations/` dừng ở `0018_servers_address.sql`; grep toàn repo không có mã `agent_clients`, `access_requests` |
| Duyệt qua Telegram | Chưa cài | cùng kế hoạch; không có `internal/telegram`, không có migration |
