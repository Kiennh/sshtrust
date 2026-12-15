# Admin portal SSHTrust

Giao diện quản trị (tiếng Việt) cho `sshtrust-ca`: quản lý server và account, cấp/thu hồi quyền (grant),
người dùng, thiết bị, chứng chỉ và tra cứu log truy cập. Chỉ gọi các endpoint có trong `api/openapi.yaml`
(`/v1/admin/*` và `/v1/devices/{id}/revoke`); không có mock. Bám API 0.10.0 (nhóm server, tag, grant theo mục tiêu, chủ thể `everyone`; xem `docs/vi/dev/access.md`).

Stack: React 19 + Vite + TypeScript, `react-router-dom`, `oidc-client-ts`; giao diện theme admin Bootstrap 5
[Tabler](https://tabler.io) (`@tabler/core`) + `@tabler/icons-webfont`, cài qua npm và tự host (không CDN, không nạp
JS của Bootstrap; sidebar, hamburger và hộp thoại do React/`<dialog>` native quản lý). Chế độ sáng/tối: `src/lib/theme.ts`
đặt `data-bs-theme` trên `<html>` theo `prefers-color-scheme` và cập nhật khi hệ điều hành đổi; `src/styles.css` chỉ là
phần bổ sung nhỏ (ma trận quyền, màu hàng log, hộp thoại). Dùng được trên màn hình hẹp (sidebar thu thành menu hamburger).

## Chạy dev

```sh
cd web/admin
npm install
cp .env.example .env.development.local   # tùy chọn: ghi đè mặc định dev (.env.development). Lưu ý: .env.local KHÔNG ghi đè được .env.development
npm run dev                    # http://localhost:5173 (cổng cố định, strictPort)
```

Điều kiện để đăng nhập được trên stack dev:

- `sshtrust-ca` chạy ở `http://localhost:8443` với `cors_origins: ["http://localhost:5173"]`.
- Trình duyệt phân giải được `keycloak` (thêm `127.0.0.1 keycloak` vào `/etc/hosts`) vì issuer là
  `http://keycloak:8080/realms/evg-dev`.
- Client Keycloak `sshtrust-admin`: public (không secret), Standard flow bật, PKCE `S256`,
  Valid redirect URIs `http://localhost:5173/*`, Valid post logout redirect URIs `http://localhost:5173/*`,
  Web origins `http://localhost:5173` (cần cho CORS của discovery và token endpoint). Token phải có
  audience `sshtrust-ca` và claim `groups` (full path, ví dụ `/sshtrust/admins`).

## Biến môi trường (Vite)

| Biến | Bắt buộc | Ý nghĩa |
| --- | --- | --- |
| `VITE_CA_URL` | không | URL gốc của sshtrust-ca; để trống = CA cùng origin với portal (caddy chia đường dẫn), image không phụ thuộc hostname |
| `VITE_OIDC_ISSUER` | có | Issuer của realm Keycloak |
| `VITE_OIDC_CLIENT_ID` | có | Client OIDC public (`sshtrust-admin`) |
| `VITE_OIDC_ELEVATED_CLIENT_ID` | không | Client OIDC public nâng quyền cho thao tác nguy hiểm (xem "Xác thực và bảo mật"); khác `VITE_OIDC_CLIENT_ID`; bắt buộc khi CA đã cấu hình client nâng quyền |
| `VITE_ADMIN_GROUP` | không | Nhóm quản trị đọc từ claim `groups` (mặc định `/sshtrust/admins`) |

Mọi biến `VITE_*` bị nhúng vào bundle nên **không đặt secret**. Thiếu biến => trang báo lỗi cấu hình.
Production: build với các biến trỏ tới CA/Keycloak thật, thêm origin của portal vào `cors_origins` của CA
và redirect URI tương ứng vào client Keycloak; server cần fallback SPA (mọi đường dẫn trả `index.html`).

## Lệnh

```sh
npm run lint     # tsc --noEmit
npm test         # vitest run
npm run build    # tsc --noEmit + vite build => dist/
```

## Xác thực và bảo mật

- Authorization Code + PKCE (S256), client public. Redirect URI: `<origin>/auth/callback`.
- Access/refresh token chỉ nằm trong bộ nhớ (`InMemoryWebStorage`), không dùng `localStorage`, không đưa vào URL
  hay log. Tải lại trang => chuyển lại Keycloak (SSO nên thường không phải gõ lại mật khẩu). Chỉ `state` và PKCE
  verifier tạm thời nằm trong `sessionStorage` để sống qua lần chuyển hướng.
- Nhóm `/sshtrust/admins` được đọc từ claim `groups` của access token **chỉ để ẩn/hiện giao diện**; CA vẫn kiểm
  tra lại ở mọi `/v1/admin/*`. Người không thuộc nhóm thấy thông báo không có quyền.
- 401 thường => đăng nhập lại; 403 => thông báo không đủ quyền; lỗi khác hiển thị trường `error` tiếng Việt của CA.
- CA không còn dùng service account: mọi lần CA gọi Keycloak (tìm người dùng, tạo/xóa client của node, tạo phiên cài)
  dùng CHÍNH access token của admin đang đăng nhập. Tài khoản admin cần quyền trên Keycloak: `view-users` (tìm người
  dùng) và `manage-clients` (tự tạo/xóa client, tạo phiên cài), cùng thuộc client `realm-management`. Thiếu quyền => CA
  trả 403 `keycloak_forbidden`; token thiếu claim `auth_time` => 403 `auth_time_missing`; token của client portal thường mang `realm-management`
  (cấu hình Keycloak sai, CA chặn mọi `/v1/admin/*`) => 403 `portal_token_overprivileged`. Ba mã này là lỗi
  cấu hình/quyền: portal hiển thị thông điệp nêu rõ quyền cần có, KHÔNG kích hoạt đăng nhập lại.
- Thao tác nguy hiểm (17, liệt kê MỘT chỗ ở `src/lib/dangerous.ts`, khớp CA): tạo server có tự tạo client Keycloak
  (`provision_node_client`), đổi `node_client` hoặc ĐỔI `env` khi sửa server, xóa server, tạo phiên cài, tạo lại secret
  của node, tạo quyền (mọi grant), duyệt thiết bị, xác nhận phần cứng thủ công (`POST /v1/admin/devices/{id}/attest`; gỡ xác nhận bằng `DELETE` không nguy hiểm), xoá hẳn thiết bị (`DELETE /v1/admin/devices/{id}`), thêm server vào nhóm (`POST /v1/admin/server-groups/{id}/members`, luôn) và đặt tag khi CÓ THÊM tag mới (`PUT /v1/admin/servers/{id}/tags`; chỉ gỡ tag thì không; `tagsAdded` ở `src/lib/serverGroups.ts`). CA chặn nếu `auth_time` cũ hơn `reauth_max_age_seconds` của
  `GET /v1/admin/features` (mặc định 300 giây) và, khi cấu hình client nâng quyền, nếu token không phải của client đó.
  Phân biệt rõ với 401 thường:
  - **Token nâng quyền (khuyến nghị, `VITE_OIDC_ELEVATED_CLIENT_ID`)**: token của portal thường (`VITE_OIDC_CLIENT_ID`)
    chỉ có `view-users`; token mang `manage-clients` thuộc client public thứ hai (ví dụ `sshtrust-admin-elevated`), ngắn
    hạn, chỉ lấy khi đăng nhập lại. `createApi` nhận `getElevatedToken`: endpoint nguy hiểm gửi token này, endpoint khác
    gửi token thường (`needsElevatedToken`); chưa có token nâng quyền thì gửi token thường và CA từ chối bằng 401
    `reauth_required` (có thể kèm `elevated: true`).
  - Lấy token: `AuthProvider.elevate()` mở cửa sổ **popup** (`UserManager` thứ hai, `signinPopup` với `prompt=login`,
    `max_age=0`, PKCE; user và state chỉ ở bộ nhớ, không `automaticSilentRenew`, không storage). Trang và form đang nhập
    được GIỮ NGUYÊN và thao tác tự chạy tiếp ngay khi có token (`runWithReauth` trong `src/lib/reauthFlow.ts`). Token
    được kiểm tra cùng `sub` với phiên thường (chống đăng nhập nhầm tài khoản khác), giữ trong `ElevatedTokenHolder`
    (`src/lib/elevated.ts`) tới khi sắp hết hạn (exp còn < 20 giây hoặc `auth_time` quá `reauth_max_age_seconds`) rồi bỏ;
    đăng xuất cũng xóa. Popup phải được phép gọi từ cú bấm "Đăng nhập lại"; bị chặn => hộp thoại báo cho phép pop-up
    rồi bấm lại (KHÔNG chuyển hướng toàn trang, vì token chỉ ở bộ nhớ: tải lại trang là mất cả phiên thường lẫn token
    nâng quyền, không dựng lại được cả hai trong một lần quay về).
  - Kiểm tra trước (chỉ để UX): `useDangerous().run(op)` (`src/lib/useDangerous.tsx`) hiện `ReauthDialog` khi chưa có token
    nâng quyền còn dùng được, chưa gửi request. CA mới là nơi quyết định: 401 `code: reauth_required` (portal đọc body,
    không phụ thuộc header `WWW-Authenticate`) => `ApiError.code` (+ `elevated`), client KHÔNG gọi `onUnauthorized`;
    `run` lấy token rồi thử lại **đúng một lần** (vẫn bị từ chối thì báo lỗi, không lặp). CA đòi `elevated: true` mà
    portal chưa đặt `VITE_OIDC_ELEVATED_CLIENT_ID` => báo lỗi cấu hình.
  - Không đặt `VITE_OIDC_ELEVATED_CLIENT_ID` (hành vi cũ, dùng khi CA chưa cấu hình client nâng quyền): kiểm tra trước theo
    `auth_time` của token thường (`authTimeFromAccessToken`); xác nhận => `reauthenticate()` gọi
    `signinRedirect({ prompt: 'login', max_age: 0 })`; `state` chỉ là đường dẫn đã qua `safeReturnPath` kèm cờ `reauth`;
    quay về hiện "Đã xác thực lại — hãy thực hiện lại thao tác", thao tác KHÔNG tự lặp lại và form mất.
  - Keycloak cho client nâng quyền (`sshtrust-admin-elevated`): public, Standard flow, PKCE `S256`, Valid redirect URIs
    **`http://localhost:5173/auth/popup-callback`** (và origin production tương ứng), Web origins `http://localhost:5173`,
    audience `sshtrust-ca`, claim `groups`, `auth_time`; chỉ client này (không phải `sshtrust-admin`) được gán
    `manage-clients`. Trang `/auth/popup-callback` chỉ chuyển URL về cửa sổ chính (`PopupCallback`), không đổi code
    lấy token.
- **Nút "Đăng nhập lấy quyền" khi 403 `keycloak_forbidden`** (thiếu `view-users`/`manage-clients` ở token thường; có
  `VITE_OIDC_ELEVATED_CLIENT_ID`): mọi nơi hiện lỗi này (ô tìm người dùng `UserPicker`, form thêm quyền, form server, hộp
  xác nhận, tạo phiên cài) hiện thông điệp cũ kèm nút (`src/components/ElevateAction.tsx`; nhận diện bằng
  `canElevateToFix` trong `src/lib/apiErrors.ts`: chỉ khi request đã gửi token THƯỜNG, vì token nâng quyền mà vẫn 403 thì
  đăng nhập lại không đổi gì). Bấm => cùng popup `AuthProvider.elevate()` (kết quả popup bị chặn/đóng/khác tài khoản
  qua `describeElevateOutcome`, nêu đúng nhãn nút) rồi TỰ CHẠY LẠI thao tác vừa lỗi (`elevateThenRetry`, `src/lib/elevateRetry.ts`):
  tìm lại người dùng ngay (bỏ debounce), gửi lại form/hộp xác nhận/lệnh cài với giá trị đang nhập. Ngoài ra `createApi`
  (`src/lib/tokenChoice.ts`): khi token thường bị 403 `keycloak_forbidden` ở `/v1/admin/*` mà đang có token nâng quyền
  còn hạn thì thử lại ĐÚNG một lần bằng token nâng quyền và nhớ route đó (chỉ khóa route, không giữ token) để các lần gõ
  sau gửi thẳng token nâng quyền, không đăng nhập lại mỗi lần. Hết hạn/bị bỏ thì quay về token thường và nút hiện lại.
- **401 thường sau khi dùng token nâng quyền** (vd. `token không hợp lệ` vì client nâng quyền thiếu mapper audience
  `sshtrust-ca`): KHÔNG đăng nhập lại ngầm (`onUnauthorized` chỉ dành cho token thường; phiên thường vẫn tốt). Client bỏ token
  nâng quyền vừa dùng (`onElevatedRejected`) và `ApiError` (`usedElevatedToken: true`) mang thông điệp tiếng Việt từ
  `describeElevatedRejection` (`src/lib/elevated.ts`): lỗi của CA + gợi ý thiếu mapper audience khi là `token không hợp lệ`.
- Hành động phá hủy (xóa server, bớt account, xóa quyền, thu hồi thiết bị/người dùng) luôn qua hộp xác nhận nêu rõ
  đối tượng và hậu quả, hiển thị `revoked_certs` trả về; xóa server và thu hồi người dùng bắt gõ lại tên.

## Màn hình

| Đường dẫn | Chức năng | Endpoint |
| --- | --- | --- |
| `/servers` | Danh sách, tìm kiếm, lọc env và tag (`?tag=`), cột tag/nhóm server, tạo server | `GET/POST /v1/admin/servers`, `GET /v1/admin/tags`, `GET /v1/admin/server-groups` |
| `/servers/:id` | Sửa (name khóa), thêm/bớt account, xóa server, quyền của server, lệnh cài node | `GET/PUT/DELETE /v1/admin/servers/{id}`, `POST /v1/admin/servers/{id}/install-sessions`, `POST /v1/admin/servers/{id}/node-client/rotate-secret`, `GET /v1/admin/grants`, `GET /v1/admin/features`, `PUT /v1/admin/servers/{id}/tags`, `GET /v1/admin/tags`, `GET /v1/admin/server-groups` |
| `/server-groups`, `/server-groups/:id` | Danh sách/tạo/đổi tên/xóa nhóm server; chi tiết: thành viên (thêm/bớt) và quyền của nhóm | `GET/POST /v1/admin/server-groups`, `GET/PUT/DELETE /v1/admin/server-groups/{id}`, `POST /v1/admin/server-groups/{id}/members`, `DELETE /v1/admin/server-groups/{id}/members/{server_id}`, `GET /v1/admin/grants` (lọc theo nhóm) |
| `/grants` | Ma trận account x chủ thể (người dùng, nhóm, thiết bị) theo server; tab "Theo người dùng / nhóm / thiết bị" xem MỌI quyền đã cấp (bảng phẳng, phân trang phía CA) hoặc lọc theo loại/chủ thể; thêm/xóa quyền (cảnh báo prod/root) | `GET/POST /v1/admin/grants`, `DELETE /v1/admin/grants/{id}`, `GET /v1/admin/users` (gợi ý), `GET /v1/admin/directory/users` (chọn người dùng khi `user_directory`), `GET /v1/admin/devices` (chọn thiết bị) |
| `/users`, `/users/:username` | Người dùng đã biết; quyền trực tiếp, cert còn hạn, thiết bị; thu hồi người dùng | `GET /v1/admin/users`, `GET /v1/admin/users/{username}/access`, `POST /v1/admin/users/{sub}/revoke` |
| `/devices` | Mọi thiết bị, lọc trạng thái/chủ sở hữu, duyệt (thao tác nguy hiểm; hộp xác nhận hiện quyền cấp riêng sẵn có), xác nhận/gỡ xác nhận phần cứng thủ công (xem dưới), thu hồi, xoá hẳn (xem dưới) | `GET /v1/admin/devices`, `POST /v1/admin/devices/{id}/approve`, `POST`/`DELETE /v1/admin/devices/{id}/attest`, `POST /v1/devices/{id}/revoke`, `DELETE /v1/admin/devices/{id}`, `GET /v1/admin/grants` (quyền của thiết bị), `GET /v1/admin/servers` (env) |
| `/certs` | Cert đã cấp, lọc user/server/đang hiệu lực, phân trang | `GET /v1/admin/certs` |
| `/audit` | Log truy cập, bộ lọc trên URL, phân trang con trỏ, chi tiết JSON, xuất CSV | `GET /v1/admin/audit` |

Ghi chú:

- Trạng thái khóa thiết bị (`DeviceKeyCell`, `keyAssurance` ở `src/lib/deviceAttest.ts`; dùng ở `/devices` và `/users/:username`) có bốn
  trạng thái phải phân biệt được: **khóa phần mềm** (`key_protection=software`); **khai báo phần cứng, chưa xác nhận** (khai
  `secure_enclave`/`tpm`... nhưng chưa attested: CA xử lý như khóa phần mềm); **đã xác minh** (`attestation_method=platform`, xanh +
  biểu tượng khiên); **quản trị viên xác nhận thủ công** (`admin`, màu cam, KHÔNG xanh/khiên; hiện sub người xác nhận, thời điểm, ghi
  chú và câu "tin vào đánh giá của quản trị viên, chưa phải bằng chứng phần cứng"). `Device.attested` là giá trị HIỆU LỰC lúc CA trả lời:
  `admin` với `attested=false` hoặc `features.admin_attestation` tắt nghĩa là CA đang bỏ qua xác nhận này (cảnh báo đỏ, `adminAttestationInEffect`).
  CA cũ (< 0.5.0) không trả `attestation_method`: `attested=true` coi là `platform`. Ô còn hiện đầy đủ `device_fingerprint` (`SHA256:...`) và
  `serial` (thiết bị tự khai, CA không kiểm chứng) khi API admin trả.
- Xoá hẳn thiết bị (0.6.0, docs/vi/dev/keys.md 3.2): nút "Xoá hẳn" (đỏ) trên mọi thiết bị, kể cả đã thu hồi; "Thu hồi" vẫn là nút riêng để chỉ
  cắt quyền. Là thao tác nguy hiểm (`reauth="device-delete"`, 401 `reauth_required` xử lý như duyệt/xác nhận: token nâng quyền, thử lại một lần).
  Hộp xác nhận nêu đối tượng và hậu quả (thu hồi mọi cert còn hạn, xoá grant gắn thiết bị, không hoàn tác, khóa không đăng ký lại được -
  409 `device_deleted`, audit được giữ) và bắt gõ lại đúng tên thiết bị. Nút vô hiệu kèm lý do khi `owner_username` trùng tài khoản đang đăng
  nhập (CA so `sub`, vẫn trả 403 `self_delete`, có thông điệp riêng); 404 báo đã xoá và làm mới danh sách khi đóng hộp thoại. Logic ở `src/lib/deviceDelete.ts`.
- Xác nhận phần cứng thủ công (docs/vi/dev/keys.md 3.1): nút "Xác nhận phần cứng" chỉ hiện khi `features.admin_attestation` bật, thiết bị `active`,
  `key_protection` ≠ `software` và chưa `platform` (thiết bị đã `admin` hiện "Xác nhận lại phần cứng", thay xác nhận cũ); vô hiệu kèm lý
  do khi `owner_username` trùng tài khoản đang đăng nhập (portal chỉ biết username; CA so `sub` và vẫn trả 403 `self_attest`). Hộp thoại
  (`AttestDeviceDialog`) nêu hậu quả (thiết bị được coi là khóa phần cứng, có thể được cấp principal prod nếu có grant và qua MFA; hệ thống
  không chứng minh được khóa nằm trong chip), hiện tên/chủ/loại khóa/ID/serial và vân tay khóa ĐẦY ĐỦ kèm nút sao chép (`CopyBlock`) để đối chiếu với máy
  thật, bắt buộc ghi chú một dòng 10..500 ký tự trong đó tối thiểu 10 chữ cái/chữ số Unicode (`validateAttestNote`; ký hiệu, emoji, dấu kết hợp
  và ký tự lấp đầy Hangul không tính; chỉ báo sớm, CA là chốt) và tick xác nhận. Là thao tác nguy hiểm (`reauth="device-attest"`, 401 `reauth_required`
  xử lý như duyệt thiết bị). Mã lỗi `admin_attestation_disabled`, `self_attest`, `device_not_active`, `software_key`, `platform_attested`,
  `not_admin_attested` có thông điệp riêng ở `describeAttestError`. "Gỡ xác nhận" (`DELETE`, chỉ thiết bị `admin`, không cần đăng nhập lại, dùng được
  cả khi cờ tắt) nêu rõ sẽ thu hồi mọi chứng chỉ còn hạn của thiết bị.
- `/servers/:id` có khối "Cài đặt trên server" (và hộp thoại ngay sau khi tạo server) với hai luồng, chọn theo
  `GET /v1/admin/features` (`chooseInstallFlow` trong `src/lib/installSession.ts`):
  - `install_sessions: true`: khối "Cài node" (`InstallSessionCard`). Nút "Tạo lệnh cài" gọi
    `POST /v1/admin/servers/{id}/install-sessions` và hiện `command` (`curl -fsSL https://<ca>/i/<token> | sudo bash`)
    kèm đồng hồ đếm ngược; hết hạn thì lệnh bị tô xám, nút sao chép bị vô hiệu, có "Tạo lệnh mới" (hủy lệnh cũ chưa
    dùng). Lệnh dùng một lần, chạy bằng root, chỉ nằm trong bộ nhớ của component (không storage/URL/log); portal
    không bao giờ thấy secret của node. Tạo phiên (CA 0.3) KHÔNG xoay secret: CA đọc secret hiện tại của client, node
    đang chạy vẫn hoạt động; lệnh hết hạn hoặc bị thay không làm hỏng gì (tạo lệnh mới). NHƯNG GET đầu tiên vào `/i/<token>`
    (kể cả của trình xem trước/unfurl của chat, email, ticket) tiêu phiên và nhận secret ĐANG DÙNG của node, secret đó vẫn
    còn hiệu lực. Rủi ro này được chấp nhận và chỉ giảm bằng cảnh báo nổi bật ngay dưới ô lệnh (chỉ hiện khi lệnh chưa hết
    hạn; nội dung và logic ở `src/lib/installLinkWarning.ts`, có test): không dán vào chat/email/ticket có xem trước link
    (Slack, Teams, Zalo...), chỉ dán vào terminal server; nghi ngờ lộ (đã dán nơi khác, hoặc lệnh báo phiên đã dùng/hết
    hạn dù chưa chạy) thì bấm "Tạo lại secret" — chỉ nhắc nút này khi nó hiện thật (`canRotateNodeSecret`), ngược lại
    nhắc nhờ quản trị Keycloak đổi secret. Chỉ dùng
    được với client do SSHTrust tạo cho đúng server (client tạo tay => 409 hiện thông điệp của CA). Tạo server có bật
    "tự tạo client Keycloak" thì lệnh được tạo tự động và `node_client_secret` không hiển thị. Lỗi 409/502 hiển thị thông điệp tiếng Việt của CA. Hạn dùng tính từ `ttl_seconds`
    kể từ lúc nhận phản hồi (không phụ thuộc lệch đồng hồ); trình đọc màn hình chỉ được báo khi sắp hết hạn/hết hạn.
  - `install_sessions` tắt: hướng dẫn 4 bước cũ, lệnh `curl -fsSL <public_url>/install.sh | sudo SSHTRUST_CLIENT_ID=<node_client> SSHTRUST_SERVER=<tên> SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret bash`
    (kèm dry-run) dựng bởi `src/lib/installCommand.ts`, giá trị chỉ nhận `[A-Za-z0-9._:-]`, lạ thì không hiện lệnh;
    chưa có `node_client` thì báo cần đặt trước; secret đặt vào file trên server, không qua portal.
  - Nút "Tạo lại secret" (đầu trang `/servers/:id`; chỉ hiện khi `features.node_client_provisioning` và server có
    `node_client`, logic `canRotateNodeSecret` trong `src/lib/nodeSecret.ts`) gọi
    `POST /v1/admin/servers/{id}/node-client/rotate-secret` (không body). Là thao tác nguy hiểm: dùng `ConfirmDialog` với
    `reauth="node-secret-rotate"` (kiểm tra `auth_time` trước + xử lý 401 `reauth_required`), bắt gõ lại tên server,
    nêu hậu quả: secret cũ mất hiệu lực NGAY, node đang chạy ngừng đồng bộ cho tới khi cài lại/cập nhật secret, mọi
    lệnh cài chưa dùng bị hủy. Thành công: hiện secret mới MỘT lần bằng `SecretField` (che mặc định) cùng số
    `cancelled_install_sessions`; secret chỉ nằm trong state của hộp thoại (đóng hoặc rời trang là mất, không
    storage/URL/log). 409 (client không do SSHTrust tạo, thiếu `node_client`, `policy.hosts`...) và 502 hiện nguyên
    `error` của CA; 403 `keycloak_forbidden` nêu cần `manage-clients`.
  - Cả hai luồng có mục "Gỡ cài đặt" (`--uninstall` từ `/install.sh`).
- Form "Thêm quyền": khi `GET /v1/admin/features` có `user_directory: true` và loại chủ thể là "Người dùng", ô Username
  thành combobox (`UserPicker`, logic thuần ở `src/lib/directorySearch.ts`): gõ >= 2 ký tự, debounce 250ms, hủy/bỏ
  kết quả cũ khi gõ tiếp, gọi `GET /v1/admin/directory/users?q=&limit=10`. Bắt buộc chọn một mục (không submit được giá
  trị gõ tự do; lỗi "Chọn người dùng từ danh sách."); prefill từ nút "Cấp" trong ma trận coi như đã chọn (CA vẫn kiểm
  tra lại). Lỗi 429/502/409 hiện thông điệp tiếng Việt; 403 `keycloak_forbidden` nêu rõ tài khoản admin cần `view-users`. `user_directory` tắt hoặc features chưa tải: giữ ô nhập tự do
  + gợi ý từ `GET /v1/admin/users`; loại "Nhóm" không đổi. Tab "Theo người dùng / nhóm / role" luôn là ô nhập tự do (để xem/
  thu hồi grant của user đã bị xóa khỏi Keycloak).
- Màn hình Quyền, tab "Theo người dùng / nhóm / role / thiết bị" (`?view=subject`): bảng phẳng, phân trang phía CA (`GET
  /v1/admin/grants?limit=&cursor=`, thứ tự created_at rồi id; `listGrantsPage` trả `{items, nextCursor, total}` đọc header
  `X-Next-Cursor`/`X-Total-Count`; thiếu header do CORS thì chỉ mất tổng). Mặc định mọi quyền; cỡ trang 25/50/100; nút
  Trước/Sau giữ chồng cursor trong bộ nhớ (`src/lib/grantList.ts`, `pager*`); đổi bộ lọc hoặc cỡ trang => về trang đầu (không bao
  giờ dùng lại cursor của bộ lọc khác), xóa hết quyền ở trang cuối => lùi một trang. Dòng "Hiển thị X–Y trong tổng N quyền".
  Cột: `account:server` (account trong `<code>`, server link sang `/servers/<id>`, badge root) | Được cấp cho | Hạn | Lý do |
  Cấp bởi | Xóa. "Được cấp cho" (`GrantSubject`, `src/lib/grantSubject.ts`): người dùng (link `/users/<u>`), nhóm (group Keycloak, badge "Nhóm"), role (realm role Keycloak, badge "Role") hoặc thiết bị
  = tên thiết bị (hoặc ID rút gọn) + chủ (link `/devices?owner=`) + badge trạng thái (`device_status`; `pending` kèm "Có hiệu
  lực khi thiết bị được duyệt"; thiếu trạng thái = CA không còn bản ghi thiết bị). Bộ lọc Loại: Tất cả (mặc định) / Người dùng /
  Nhóm (group Keycloak) / Role (realm role Keycloak) / Thiết bị gửi `subject_type`; ô chủ thể (khớp chính xác, bắt buộc chọn loại, `validateSubject`; thiết bị = ID 32 hex,
  chữ hoa tự đổi thường) gửi thêm `subject` và vẫn phân trang. URL: `?view=subject` = tất cả; `&type=user|group|role|device` và
  `&subject=` giữ nguyên ý nghĩa (có `subject` mà thiếu `type` coi là `user`). Không lọc phía client; quyền hết hạn làm mờ kèm badge.
- Loại chủ thể `role` (API 0.9.0) = realm role Keycloak (claim `realm_access.roles`); `group` = tên group ngay dưới `/ssh/`
  (vd. `dev-team` ↔ `/ssh/dev-team`, không gồm `/`). Form "Thêm quyền" có chú thích theo loại và validate phía client
  (`validateSubject`: regex `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`; role cấm `offline_access`, `uma_authorization`,
  `default-roles-*`); CA vẫn là nơi quyết định cuối (400 hiển thị thông điệp CA, 409 trùng như cũ). Grant role không tra Keycloak
  nên không có gợi ý/kiểm tra tồn tại. Cột "Nguồn" ở trang người dùng hiển thị `via` dạng `role:<tên>` là "role <tên>".
- Ma trận "Theo server" vẫn gọi `listGrants` KHÔNG limit (CA trả đủ grant của server); cột chủ thể gồm người dùng, nhóm, role rồi thiết bị
  (nhãn tên thiết bị + chủ + trạng thái); ô "+" của cột thiết bị mở form với thiết bị đã chọn sẵn.
- Form "Thêm quyền" có loại chủ thể "Thiết bị" (`DevicePicker`, logic `src/lib/devicePicker.ts`): chọn từ `GET /v1/admin/devices`
  (tìm theo chủ/tên/ID; thiết bị `revoked` hiện nhưng không chọn được; `pending` chọn được kèm cảnh báo "có hiệu lực khi được
  duyệt") hoặc dán ID 32 hex. Không gọi thư mục Keycloak. Lỗi CA: 400 `device_not_found`, 409 `device_revoked` và 409 trùng của thiết
  bị được diễn giải bằng tiếng Việt ở `describeGrantError` (`src/lib/apiErrors.ts`). Tạo grant vẫn là thao tác nguy hiểm (token nâng quyền).
  Hộp xóa quyền có nhánh thiết bị: chỉ cert còn hạn của đúng thiết bị đó mang principal đó bị thu hồi (`deleteConsequence`).
- Hộp xác nhận duyệt thiết bị (`DeviceActions`, dùng cả ở `/devices` và `/users/:username`) hiện khối `DevicePendingGrants`: grant riêng cho
  thiết bị `pending` được phép tạo và có hiệu lực ngay khi duyệt, nên trước khi xác nhận portal tra `GET /v1/admin/grants?subject_type=device&subject=<id>&limit=100`
  (tổng từ `X-Total-Count`) và dựng thông điệp bằng hàm thuần `summarizePendingGrants` (`src/lib/pendingGrants.ts`, có test): "Thiết bị này đã có N
  quyền cấp riêng, sẽ có hiệu lực ngay khi duyệt:" + danh sách `account:server` (tối đa 10, rồi "và M quyền khác"); quyền đã hết hạn không tính
  (ghi chú riêng); nổi bật khi có account `root` hoặc server `env=prod` (grant không mang env nên portal tra thêm `GET /v1/admin/servers` theo
  `server_id`; không tra được thì chỉ mất cảnh báo prod); nhiều hơn 100 quyền thì ghi "ít nhất" và chỉ rõ phần chưa kiểm tra; không có quyền thì ghi
  "chưa có quyền cấp riêng nào". Lỗi tra cứu (mạng/403) chỉ hiện cảnh báo "không kiểm tra được quyền cấp sẵn", KHÔNG chặn nút Duyệt hay đóng hộp.
- Trang người dùng: cột "Nguồn" của quyền trực tiếp là "người dùng" hoặc "thiết bị" (`UserGrant.via=device`, kèm link tới quyền của
  thiết bị đó); quyền thiết bị chỉ có hiệu lực trên đúng thiết bị.
- Trang người dùng chỉ hiện quyền cấp trực tiếp cho username; quyền cấp theo nhóm Keycloak không hiện ở bảng quyền
  (CA không biết thành viên nhóm) nhưng phản ánh trong danh sách cert còn hạn.
- Log: nhãn tiếng Việt cho action ở `src/lib/auditFilter.ts` (gồm `install_session.create/consume`,
  `node_client.rotate_secret`, `device.delete` (nhãn "Xoá hẳn thiết bị"; chi tiết hiện `previously_revoked`, `revoked_certs`, `deleted_grants` ở dạng đọc được trước JSON, `src/lib/auditDetail.ts`), `device.attest`/`device.unattest`/`device.attest_revoked_policy` (CA thu hồi cert của thiết bị xác nhận thủ công khi khởi động với cờ tắt; nằm trong nhóm lọc "Thiết bị"; chi tiết ghi chú/vân tay/người trước hiển thị ở JSON chi tiết như mọi hành động); nhóm lọc "Lệnh cài node", "Client của node"). Bộ lọc nằm trong query string (`user`, `actor`, `action` lặp được, `server`, `account`, `device_id`, `serial`,
  `result`, `source`, `range`=`1h|24h|7d|30d|all|custom`, `from`, `to`) nên chia sẻ link được; không bao giờ chứa
  token. Mặc định 24 giờ qua. Sự kiện node có `verified:false` được đánh dấu "chưa xác minh".
- Xuất CSV: CA cắt ở 10.000 dòng; khi bị cắt portal cảnh báo và (nếu đọc được header `X-SSHTrust-Next-Cursor`)
  cho "Xuất tiếp phần sau".
- Nhóm server và tag (API 0.10.0): `/server-groups` (danh sách, tạo kèm thành viên ban đầu, đổi tên/mô tả, xóa) và `/server-groups/:id` (thành viên, quyền của nhóm).
  Xóa nhóm bắt gõ lại tên, nêu số grant bị xóa theo và việc thu hồi cert (`describeGroupDelete`); không cần đăng nhập lại. Bớt thành viên có hộp xác nhận nêu thu hồi.
  Thêm thành viên (`AddMembersDialog`) là thao tác nguy hiểm (`reauth="group-members"`; danh sách đã chọn được giữ khi đăng nhập lại/thử lại), nêu số quyền
  của nhóm sẽ có hiệu lực ngay và cảnh báo server prod. Tag của server: `ServerTagsCard` ở `/servers/:id` sửa cục bộ rồi "Lưu tag" (PUT thay TOÀN BỘ tập tag); hộp xác nhận
  tách tag thêm (cần đăng nhập gần đây: chỉ khi có tag mới, `reauth="server-tags"`) và tag gỡ (thu hồi cert). Tag: `^[a-z0-9][a-z0-9-]{0,31}$`, tối đa 16, phân biệt hoa thường;
  tag `prod` không làm server thành prod. Danh sách server hiện cột Tag/Nhóm và lọc theo tag (`?tag=`). Nhóm/tag là phần bổ sung: lỗi tải (CA cũ) không chặn danh sách server.
- Grant theo mục tiêu (`src/lib/grantTarget.ts`): form "Thêm quyền" chọn mục tiêu Một server | Nhóm server | Tag (gửi đúng một trường `server_id`/`server_group_id`/`tag` cùng
  `target_type`). Nhóm/tag: account nhập tự do (gợi ý từ account của thành viên), quyền phủ mọi server thuộc mục tiêu có account đó, tính động; cảnh báo riêng. Chủ thể "Mọi người
  dùng" (`everyone`): cảnh báo nổi bật + bắt tick xác nhận (không áp dụng prod/root/`policy.sensitive`), chặn sớm account `root` và server prod khi mục tiêu là server (CA chặn lại ở 400).
  Grant nhóm/tag có `server` và `principal` RỖNG: bảng quyền hiện account + badge loại mục tiêu + tên nhóm/tag (`GrantTarget`), hộp xóa dùng `principalScope` thay principal. Tab
  "Theo chủ thể / mục tiêu" lọc thêm theo mục tiêu (`?target=server|server_group|tag&group=<id>&tag=`) và chủ thể `everyone` (`?type=everyone`).
- `UserGrant.via` là chuỗi tự do (0.10.0 có hậu tố `@server-group:<tên>` / `@tag:<tag>`, vd. `role:ops@tag:web`); `parseVia`/`viaLabel` (`src/lib/grantSubject.ts`) đọc được cả giá trị lạ.

### Workload access (0.18.0)

- `/workloads` (danh sách, lọc, huy hiệu số mục chờ duyệt, "Đăng ký workload" trước) và `/workloads/:id`: khối **"Đã xác minh bởi CA"** (issuer, subject, claim ghim/thấy lần cuối, IP) tách khỏi khối **"Lời khai của workload — không tin cậy"** (name, owner, description, lý do mục). Lời khai đi qua `untrustedView` (`src/lib/workloads.ts`: bỏ ký tự điều khiển và bidi, cắt 500 ký tự) và chỉ hiển thị dạng văn bản thuần trong khối code.
- Duyệt mục (`ApproveAccessDialog`, `reauth="workload-approve"`): gửi lại `digest` mục đã xem, chỉ thu hẹp (TTL, hết hạn, CIDR, server của nhóm/tag; trường không đổi không gửi), ghi chú ≥ 10 ký tự không tính khoảng trắng với mục nhạy cảm, tóm tắt rủi ro bằng lời ngay trước nút, cảnh báo khi mục nhạy cảm không có IP nguồn. Không có đường duyệt tự động; `tests` quét mã để giữ điều đó (`src/lib/workloadGuard.test.ts`).
- Tạm ngưng, thu hồi chứng chỉ, từ chối và thu hồi mục dùng `ConfirmDialog` (không cần đăng nhập gần đây theo openapi). Bỏ tạm ngưng, thêm mục, duyệt và tạo phiên bản profile cần đăng nhập gần đây (`RULES` trong `src/lib/dangerous.ts`).
- Chứng chỉ gần đây: `GET /v1/admin/certs?user=wl-<tên>` (KeyID của workload có tiền tố `wl-`).
- `/exec-profiles` và `/exec-profiles/:name`: xem phiên bản, mục quyền đang dùng (`used_by`), cảnh báo regex quá rộng (`broadRegexReasons`), tạo phiên bản mới (bất biến).
- Hai mục điều hướng chỉ hiện khi `features.workload_access` bật; tắt thì trang báo tính năng tắt.
- Chưa có (thiếu endpoint hoặc chưa làm): danh sách issuer để chọn (CA không có endpoint; ô nhập tự do), phân trang danh sách workload (CA chưa có cursor), sửa (`PUT`) và xóa workload, chỉ báo số mục chờ duyệt trên thanh điều hướng.

## Cấu trúc

```
src/api/        client + kiểu dữ liệu bám openapi.yaml (types.ts)
src/auth/       AuthProvider (oidc-client-ts, token trong bộ nhớ)
src/lib/        logic thuần có test: bộ lọc audit <-> URL, kiểm tra nhóm admin, validate, CSV, ma trận quyền,
                xác nhận phần cứng thủ công (deviceAttest.ts), danh sách/phân trang quyền (grantList.ts), nhãn chủ thể (grantSubject.ts), chọn thiết bị (devicePicker.ts), quyền cấp sẵn khi duyệt thiết bị (pendingGrants.ts), kiểm tra đăng nhập gần đây (reauth.ts, claims.ts, returnPath.ts); hook useDangerous.tsx
src/pages/      các màn hình
src/components/ hộp thoại xác nhận và đăng nhập lại (ReauthDialog), form server/grant, thành phần UI nhỏ (ui.tsx: bọc class Tabler)
```
