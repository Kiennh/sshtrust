# Admin portal SSHTrust

Giao diện quản trị (tiếng Việt) cho `sshtrust-ca`: quản lý server và account, cấp/thu hồi quyền (grant),
người dùng, thiết bị, chứng chỉ và tra cứu log truy cập. Chỉ gọi các endpoint có trong `api/openapi.yaml`
(`/v1/admin/*` và `/v1/devices/{id}/revoke`); không có mock.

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
| `VITE_CA_URL` | có | URL gốc của sshtrust-ca |
| `VITE_OIDC_ISSUER` | có | Issuer của realm Keycloak |
| `VITE_OIDC_CLIENT_ID` | có | Client OIDC public (`sshtrust-admin`) |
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
- 401 => đăng nhập lại; 403 => thông báo không đủ quyền; lỗi khác hiển thị trường `error` tiếng Việt của CA.
- Hành động phá hủy (xóa server, bớt account, xóa quyền, thu hồi thiết bị/người dùng) luôn qua hộp xác nhận nêu rõ
  đối tượng và hậu quả, hiển thị `revoked_certs` trả về; xóa server và thu hồi người dùng bắt gõ lại tên.

## Màn hình

| Đường dẫn | Chức năng | Endpoint |
| --- | --- | --- |
| `/servers` | Danh sách, tìm kiếm, lọc env, tạo server | `GET/POST /v1/admin/servers` |
| `/servers/:id` | Sửa (name khóa), thêm/bớt account, xóa server, quyền của server, lệnh cài node | `GET/PUT/DELETE /v1/admin/servers/{id}`, `POST /v1/admin/servers/{id}/install-sessions`, `GET /v1/admin/grants`, `GET /v1/admin/features` |
| `/grants` | Ma trận account x chủ thể theo server; xem theo user/nhóm; thêm/xóa quyền (cảnh báo prod/root) | `GET/POST /v1/admin/grants`, `DELETE /v1/admin/grants/{id}`, `GET /v1/admin/users` (gợi ý), `GET /v1/admin/directory/users` (chọn người dùng khi `user_directory`) |
| `/users`, `/users/:username` | Người dùng đã biết; quyền trực tiếp, cert còn hạn, thiết bị; thu hồi người dùng | `GET /v1/admin/users`, `GET /v1/admin/users/{username}/access`, `POST /v1/admin/users/{sub}/revoke` |
| `/devices` | Mọi thiết bị, lọc trạng thái/chủ sở hữu, duyệt, thu hồi | `GET /v1/admin/devices`, `POST /v1/admin/devices/{id}/approve`, `POST /v1/devices/{id}/revoke` |
| `/certs` | Cert đã cấp, lọc user/server/đang hiệu lực, phân trang | `GET /v1/admin/certs` |
| `/audit` | Log truy cập, bộ lọc trên URL, phân trang con trỏ, chi tiết JSON, xuất CSV | `GET /v1/admin/audit` |

Ghi chú:

- `/servers/:id` có khối "Cài đặt trên server" (và hộp thoại ngay sau khi tạo server) với hai luồng, chọn theo
  `GET /v1/admin/features` (`chooseInstallFlow` trong `src/lib/installSession.ts`):
  - `install_sessions: true`: khối "Cài node" (`InstallSessionCard`). Nút "Tạo lệnh cài" gọi
    `POST /v1/admin/servers/{id}/install-sessions` và hiện `command` (`curl -fsSL https://<ca>/i/<token> | sudo bash`)
    kèm đồng hồ đếm ngược; hết hạn thì lệnh bị tô xám, nút sao chép bị vô hiệu, có "Tạo lệnh mới" (hủy lệnh cũ chưa
    dùng). Lệnh dùng một lần, chạy bằng root, chỉ nằm trong bộ nhớ của component (không storage/URL/log); portal
    không bao giờ thấy secret của node. Tạo server có bật "tự tạo client Keycloak" thì lệnh được tạo tự động và
    `node_client_secret` không hiển thị. Lỗi 409/502 hiển thị thông điệp tiếng Việt của CA. Hạn dùng tính từ `ttl_seconds`
    kể từ lúc nhận phản hồi (không phụ thuộc lệch đồng hồ); trình đọc màn hình chỉ được báo khi sắp hết hạn/hết hạn.
  - `install_sessions` tắt: hướng dẫn 4 bước cũ, lệnh `curl -fsSL <public_url>/install.sh | sudo SSHTRUST_CLIENT_ID=<node_client> SSHTRUST_SERVER=<tên> SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret bash`
    (kèm dry-run) dựng bởi `src/lib/installCommand.ts`, giá trị chỉ nhận `[A-Za-z0-9._:-]`, lạ thì không hiện lệnh;
    chưa có `node_client` thì báo cần đặt trước; secret đặt vào file trên server, không qua portal.
  - Cả hai luồng có mục "Gỡ cài đặt" (`--uninstall` từ `/install.sh`).
- Form "Thêm quyền": khi `GET /v1/admin/features` có `user_directory: true` và loại chủ thể là "Người dùng", ô Username
  thành combobox (`UserPicker`, logic thuần ở `src/lib/directorySearch.ts`): gõ >= 2 ký tự, debounce 250ms, hủy/bỏ
  kết quả cũ khi gõ tiếp, gọi `GET /v1/admin/directory/users?q=&limit=10`. Bắt buộc chọn một mục (không submit được giá
  trị gõ tự do; lỗi "Chọn người dùng từ danh sách."); prefill từ nút "Cấp" trong ma trận coi như đã chọn (CA vẫn kiểm
  tra lại). Lỗi 429/502/409 hiện thông điệp tiếng Việt. `user_directory` tắt hoặc features chưa tải: giữ ô nhập tự do
  + gợi ý từ `GET /v1/admin/users`; loại "Nhóm" không đổi. Tab "Theo người dùng / nhóm" luôn là ô nhập tự do (để xem/
  thu hồi grant của user đã bị xóa khỏi Keycloak).
- Trang người dùng chỉ hiện quyền cấp trực tiếp cho username; quyền cấp theo nhóm Keycloak không hiện ở bảng quyền
  (CA không biết thành viên nhóm) nhưng phản ánh trong danh sách cert còn hạn.
- Log: bộ lọc nằm trong query string (`user`, `actor`, `action` lặp được, `server`, `account`, `device_id`, `serial`,
  `result`, `source`, `range`=`1h|24h|7d|30d|all|custom`, `from`, `to`) nên chia sẻ link được; không bao giờ chứa
  token. Mặc định 24 giờ qua. Sự kiện node có `verified:false` được đánh dấu "chưa xác minh".
- Xuất CSV: CA cắt ở 10.000 dòng; khi bị cắt portal cảnh báo và (nếu đọc được header `X-SSHTrust-Next-Cursor`)
  cho "Xuất tiếp phần sau".

## Cấu trúc

```
src/api/        client + kiểu dữ liệu bám openapi.yaml (types.ts)
src/auth/       AuthProvider (oidc-client-ts, token trong bộ nhớ)
src/lib/        logic thuần có test: bộ lọc audit <-> URL, kiểm tra nhóm admin, validate, CSV, ma trận quyền
src/pages/      các màn hình
src/components/ hộp thoại xác nhận, form server/grant, thành phần UI nhỏ (ui.tsx: bọc class Tabler)
```
