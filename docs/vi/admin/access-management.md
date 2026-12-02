# Quản lý server, tài khoản và quyền truy cập

Tài liệu cho quản trị viên. Ngôn ngữ: Tiếng Việt · [English](../../en/admin/access-management.md)

Quyền SSH được quản lý trong CA, không sửa tay trên server.

## 1. Khái niệm

- **Server**: tên, hostname (tên host certificate), `address` tùy chọn (IP hoặc tên DNS để kết nối; rỗng = nối thẳng hostname; không phải principal, không dính `host_allow`), port, môi trường (`dev|staging|prod`), các **account** đăng nhập trên server, và `node_client` (client Keycloak của `sshtrust-node` trên máy đó).
- **Quyền (grant)**: cho một **người dùng**, một **nhóm** (role Keycloak `/ssh/<role>`) hoặc **riêng một thiết bị** vào một account của một server, có thể kèm hạn và lý do. Chứng chỉ mang principal `<server>:<account>`.
  - Grant thiết bị (`subject_type=device`, `subject` = ID thiết bị) chỉ đưa principal vào chứng chỉ khi ký từ đúng thiết bị đó (thuộc người gọi, đang `active`), cộng với grant người dùng/nhóm; thiết bị khác của cùng người dùng không nhận. Cấp cho thiết bị `pending` được và có hiệu lực khi thiết bị được duyệt; thiết bị `revoked` bị từ chối (409).
  - `GET /v1/admin/grants` hỗ trợ phân trang bằng `limit` (1-500) và `cursor`, kèm header `X-Next-Cursor`, `X-Total-Count`; vắng `limit` thì trả đủ.
  - Grant theo nhóm server, tag và chủ thể `everyone`: [access.md](../dev/access.md).
- **Xóa quyền**: xóa grant (hoặc bớt account, xóa server) sẽ đưa chứng chỉ còn hạn mang principal đó vào KRL; người dùng xin lại chứng chỉ sẽ không còn principal đó. `sshtrust-node` đồng bộ file principals (`/etc/ssh/sshtrust/principals/<account>`) từ CA mỗi phút.

## 2. Môi trường (`env`)

`env` là thuộc tính của **từng server**, lưu trong bảng `servers` của CA (không có cấu hình môi trường riêng, không có "không gian" gộp nhiều server). Đặt khi tạo server và đổi ở admin portal (Servers → sửa; `PUT /v1/admin/servers/{id}`). Chính sách đọc `env` ở `internal/policy/access.go`:

| env | Step-up MFA | TTL chứng chỉ | Khóa phần mềm |
| --- | --- | --- | --- |
| `dev` | không (trừ account `root`) | `policy.default_ttl` | cho phép, TTL tối đa `policy.software_key_ttl` |
| `staging` | như `dev` (chưa có quy tắc riêng, dùng để phân biệt/lọc) | như `dev` | như `dev` |
| `prod` | bắt buộc, mọi account | ngắn: `policy.sensitive_ttl` | từ chối; chỉ khóa phần cứng đã được CA xác minh attestation (xem [keys.md](../dev/keys.md)) |

- Đổi `env` (mọi chiều) là thao tác nguy hiểm: đòi đăng nhập lại bằng client nâng quyền và **thu hồi mọi chứng chỉ còn hạn** của các account trên server đó.
- Ngoài `env`, `policy.sensitive` / `policy.software_key_denied` (glob theo principal, mặc định `prod-*` và `root`) vẫn áp độc lập theo *tên* server: server tên `prod-*` bị coi nhạy cảm dù `env=dev`.
- Account `root` là nhạy cảm ở mọi môi trường: TTL ngắn, cần MFA (step-up).

## 3. Admin portal

Admin (nhóm `/sshtrust/admins`) quản lý **chỉ qua admin portal** (`web/admin`). Màn hình: Servers, Quyền, Người dùng, Thiết bị, Chứng chỉ, **Log truy cập**. Chi tiết từng màn hình: [`web/admin/README.md`](../../../web/admin/README.md).

CLI `sshtrust` không có nhóm lệnh `admin`. CA chỉ nhận `/v1/admin/*` từ token của client admin portal (`keycloak.admin_portal_client`, bắt buộc ở mọi cấu hình, và `admin_elevated_client` nếu có); token của client CLI (`sshtrust-client`) luôn bị 403 dù admin đang đăng nhập CLI, nên một token CLI bị lộ không dùng được để quản trị. Việc cần làm trong portal: duyệt thiết bị, tạo server và quyền, tra audit.

### Duyệt thiết bị mới

Thiết bị mới enroll ở trạng thái `pending` (chưa xin được chứng chỉ). Admin vào **Thiết bị**, đối chiếu thông tin (tên, nền tảng, serial, vân tay khóa) rồi **Duyệt**. Duyệt là thao tác nguy hiểm: cần đăng nhập gần đây (xem mục 4).

## 4. Tự tạo client Keycloak cho node (tùy chọn, mặc định tắt)

Bật bằng `keycloak.admin_api: true` (dev: `ADMIN_API=true`). CA **không có service account** và không lưu file secret: tạo, xóa và xoay client node gọi Keycloak Admin API bằng chính access token của admin đang đăng nhập portal (không lưu). `keycloak.admin_portal_client` (portal thường, chỉ `view-users`) luôn bắt buộc; bật `admin_api` thì bắt buộc khai thêm `keycloak.admin_elevated_client` (client nâng quyền, token ngắn hạn mang `manage-clients`), hai client phải khác nhau; `admin_reauth_max_age` (mặc định `5m`) là tuổi tối đa của lần đăng nhập cho thao tác nguy hiểm.

Tám thao tác nguy hiểm (tạo server có provision client node, đổi `node_client`, đổi env, xóa server, tạo phiên cài, xoay secret node, tạo grant, duyệt thiết bị) đòi đăng nhập lại bằng client nâng quyền; quá hạn hoặc sai client thì 401 `reauth_required`, chưa ghi gì. Token thiếu role thì Keycloak từ chối và CA trả 403 `keycloak_forbidden`.

- Secret client node chỉ hiện một lần (response tạo server, hoặc `POST /v1/admin/servers/{id}/node-client/rotate-secret`).
- Phiên cài `/i/<token>` **đọc** secret hiện tại của node (không xoay), CA giữ ciphertext mã hóa bằng install token. Link `/i/` là credential: **không dán vào chat/email/ticket có xem trước link** (trình unfurl gửi GET tới link và có thể lấy mất secret mà node thật không biết; portal cảnh báo ngay chỗ copy). Nghi ngờ đã lộ thì xoay secret bằng nút "Tạo lại secret".
- Client ID đã tồn tại thì 409 (CA không nhận client có sẵn). Xóa server hoặc đổi `node_client` chỉ xóa client do SSHTrust tạo (attribute `sshtrust_server_id`), không bao giờ xóa client tạo tay.
- Keycloak lỗi thì thao tác trả lỗi (fail-closed); node đang chạy không bị ảnh hưởng.
- Reverse proxy/WAF/log không được ghi response body của `POST /v1/admin/servers`, `/i/*` và endpoint tìm người dùng.

Cấu hình Keycloak và cách nâng cấp từ bản cũ: [`deploy/README-node.md`](../../../deploy/README-node.md), mục "Keycloak Admin API bằng token của admin" và "Thao tác nguy hiểm: client nâng quyền" (4 điều kiện: role theo nhóm, scope mapping + tắt "Full scope allowed", claim `auth_time`, redirect URI).

## 5. Thư mục người dùng Keycloak (đi kèm `admin_api`)

Khi `admin_api` bật, portal tìm người dùng khi thêm quyền bằng token thường của `admin_portal_client` (chỉ cần `view-users`), và `POST /v1/admin/grants` từ chối username không có hoặc bị vô hiệu hóa trên Keycloak (Keycloak lỗi thì 502, không tạo grant).

- `view-users` liệt kê được người dùng cả realm nên nên dùng realm riêng; CA giới hạn tìm kiếm (≥2 ký tự, tối đa 20 kết quả, 60 lần/phút mỗi admin).
- Kiểm tra chỉ chạy lúc tạo grant: grant gắn với username, nên user bị xóa rồi tạo lại cùng username vẫn kế thừa grant cũ.

## 6. Log truy cập

CA ghi audit cho cấp/từ chối chứng chỉ, thao tác quản trị và thiết bị. Nếu `sshtrust-node` chạy với `-ship-logins` (xem [`deploy/README-node.md`](../../../deploy/README-node.md)), các lần **đăng nhập SSH thật** cũng được gửi về; CA đánh dấu `verified` khi serial và `KeyID` khớp chứng chỉ đã cấp.

- Admin: màn hình **Log truy cập** trong portal (lọc theo người dùng, server, account, thiết bị, serial, thời gian; xuất CSV).
- Người dùng xem log của chính mình: `sshtrust log`.
- Thời gian lưu: `audit.retention_days`.
