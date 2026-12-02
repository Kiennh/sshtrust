# Cấp quyền theo nhóm server, tag và cho mọi người dùng

Tài liệu hành vi của API 0.10.0 (migration `0015_server_groups_tags.sql`). Luật về loại khóa, attestation, step-up và `prod` vẫn ở `docs/vi/dev/keys.md`; ở đây chỉ mô tả *ai* được principal `<server>:<account>` nào.

## 1. Mô hình

Một grant gồm **chủ thể** (ai), **mục tiêu** (server nào) và **account**.

| Mục tiêu (`target_type`) | Trường | Phủ những server nào |
| --- | --- | --- |
| `server` (mặc định, như trước) | `server_id` | đúng server đó |
| `server_group` | `server_group_id` | mọi server đang là thành viên của nhóm |
| `tag` | `tag` | mọi server đang mang tag |

| Chủ thể (`subject_type`) | `subject` |
| --- | --- |
| `user` | `preferred_username` |
| `group` | tên nhóm Keycloak ngay dưới `policy.group_prefix` |
| `role` | realm role Keycloak (`docs/vi/dev/keys.md` mục 7) |
| `device` | ID thiết bị (chỉ chính thiết bị đó) |
| `everyone` (mới) | bỏ trống hoặc `everyone` — mọi người dùng đã xác thực |

Grant nhóm/tag cho principal `<server>:<account>` của **mỗi** server thuộc mục tiêu **có** account đó. Server không có account thì không được gì (không lỗi). Ví dụ: grant `role:ops` → `tag:web`, account `deploy`; server `web1` (account `deploy`, tag `web`) và `web2` (account `app`, tag `web`) ⇒ người có role `ops` được `web1:deploy`, không được gì trên `web2`.

**Tính động.** Quyền được tính **lúc xin chứng chỉ** (và lúc `GET /v1/servers`), không nhân bản thành grant từng server:

- thêm server vào nhóm / gắn tag ⇒ có quyền ngay ở lần xin cert kế tiếp;
- bỏ server khỏi nhóm / gỡ tag / xóa grant / xóa nhóm ⇒ mất quyền và **thu hồi** (mục 4).

Grant nhóm/tag **hợp** (union) với grant trực tiếp và với nhau. Mọi luật còn lại tính theo server/account, không theo nguồn grant: nhạy cảm (prod, `root`, `policy.sensitive`) ⇒ step-up MFA và TTL `sensitive_ttl`; prod và `software_key_denied` ⇒ không cấp cho khóa phần mềm; hạn grant giới hạn TTL; `KeyID` = `<preferred_username>@<device-id>` không đổi. Định dạng thông điệp proof-of-possession không đổi.

## 2. Nhóm server và tag

- **Tên nhóm:** `^[a-z0-9][a-z0-9.-]{0,62}$`, duy nhất. Đổi tên được: grant và thành viên gắn theo `id` nên đổi tên không thay đổi quyền, không thu hồi gì (via/audit về sau hiện tên mới).
- **Tag:** `^[a-z0-9][a-z0-9-]{0,31}$`, tối đa 16 tag mỗi server, so khớp **chính xác** (không glob, phân biệt hoa thường — chữ hoa bị từ chối). Tag chỉ là nhãn; tag tên `prod` **không** làm server thành prod (chỉ `env` quyết định).
- Một server thuộc được nhiều nhóm và mang nhiều tag. Xóa server ⇒ thành viên và tag của nó biến mất theo (cert đã bị thu hồi như khi xóa server).
- `PUT /v1/admin/servers/{id}` **không** đụng tới tag/thành viên; tag đặt riêng bằng `PUT /v1/admin/servers/{id}/tags` (thay toàn bộ tập tag).

## 3. Chủ thể `everyone`

Khớp mọi token **người dùng** đã xác thực (có `sub` và `preferred_username`, không phải service account). Ràng buộc an toàn:

- **Không bao giờ** cho principal nhạy cảm: server `env=prod`, account `root` (mọi server), hoặc principal khớp `policy.sensitive`.
- Chặn ở **API** (400): mục tiêu `server` kiểm cả env/pattern; mọi mục tiêu: account `root`. DB có CHECK chặn `root`.
- Chặn ở **policy** (phòng thủ chiều sâu): lúc cấp cert, grant `everyone` bị bỏ qua cho mọi principal nhạy cảm — kể cả server prod nằm trong nhóm/tag, server đổi sang prod sau khi tạo grant, hoặc pattern `policy.sensitive` mới thêm.
- Người dùng có tên vẫn nhận được principal prod của cùng nhóm qua grant `user`/`group`/`role` (với đủ luật step-up, khóa phần cứng).
- Seed cấu hình không tạo được grant `everyone` (chỉ admin portal, có đăng nhập lại và audit).

Lưu ý phạm vi (chưa thay đổi hành vi; chờ người dùng quyết định):

- `everyone` = **mọi token người dùng hợp lệ trong realm** có `aud: sshtrust-ca`, không chỉ nhân viên trong danh sách nào. Nếu realm cho **tự đăng ký** (user registration) hoặc **IdP brokering** (đăng nhập qua Google, Azure AD, SAML… tự tạo tài khoản), mọi người tạo được tài khoản đều thành "everyone" — rộng hơn dự kiến. Tắt tự đăng ký / giới hạn IdP trước khi dùng `everyone`.
- Đổi `policy.sensitive` hoặc `policy.software_key_denied` (sửa cấu hình rồi khởi động lại CA) **không thu hồi** cert `everyone` đang còn hạn: principal vừa thành nhạy cảm chỉ bị chặn từ lần cấp kế tiếp; cert cũ sống tới hết hạn (TTL ngắn). Cần cắt ngay thì xóa grant (thu hồi) hoặc thu hồi theo user.
- `everyone` vẫn áp dụng cho server `staging` (chỉ `prod`, `root`, `policy.sensitive` bị loại).

Khuyến nghị: đặt `expires_at` cho grant `everyone`, và chỉ dùng cho account không đặc quyền (vd account chỉ đọc log). Server `staging` vẫn nhận grant `everyone` nếu không khớp `policy.sensitive`: muốn chặn cả staging, thêm pattern vào `policy.sensitive`.

## 4. Thu hồi

Mỗi thao tác dưới đây đưa serial của mọi cert còn hạn mang principal bị ảnh hưởng vào KRL **trong cùng giao dịch** với thay đổi, và ghi audit:

| Thao tác | Principal bị thu hồi |
| --- | --- |
| Xóa grant nhóm/tag | `<server>:<account>` của mọi server đang thuộc mục tiêu (có account) |
| Bỏ server khỏi nhóm | `<server>:<account>` của mọi grant nhắm nhóm |
| Gỡ tag khỏi server | `<server>:<account>` của mọi grant nhắm tag bị gỡ |
| Xóa nhóm | như xóa từng grant của nhóm (grant bị xóa theo) |

Phạm vi theo chủ thể như trước: grant `user` chỉ thu hồi cert của user đó, `device` chỉ cert cấp cho thiết bị đó, `group`/`role`/`everyone` thu hồi cert của **mọi** người dùng mang principal (CA không biết cert đến từ grant nào; người dùng còn quyền khác chỉ cần xin cert mới). Thêm thành viên, gắn tag, đổi tên nhóm không thu hồi gì.

Tính đồng thời (PostgreSQL, nhiều bản CA): thao tác lấy khóa theo thứ tự cố định — hàng `server_groups` (`FOR UPDATE`) hoặc khóa tag toàn cục, rồi khóa advisory từng server theo thứ tự id. Danh sách thành viên luôn được đọc bằng câu lệnh **mới sau khi đã giữ khóa** (READ COMMITTED: câu lệnh chờ khóa vẫn dùng snapshot lúc bắt đầu), nên thành viên vừa được thêm song song không bị bỏ sót khi thu hồi. Lần kiểm tra lại sau khi cấp cert (`AccessForRecheck`) lấy khóa chia sẻ của các server trong cert, nên một thao tác thu hồi chạy song song hoặc thấy được cert mới, hoặc cert đó bị chính lần kiểm tra lại thu hồi.

## 5. Đăng nhập lại (thao tác nguy hiểm)

Cấp quyền cần đăng nhập gần đây (`admin_reauth_max_age`): tạo grant (mọi loại), **thêm server vào nhóm**, **đặt tag mà có thêm ít nhất một tag mới**, **`PUT /v1/admin/servers/{id}` thêm account mới** (grant nhóm/tag/everyone có thể đã nhắm account đó, nên thêm account là cấp quyền ngay). Không cần: tạo nhóm (nhóm mới chưa có grant), đổi tên/xóa nhóm, bỏ server khỏi nhóm, chỉ gỡ tag, bớt account, xóa grant — thu hồi không bao giờ bị chậm lại.

Việc "có thêm tag mới không" được kiểm lại **trong** giao dịch: nếu tag của server đổi giữa lúc CA đọc và lúc ghi khiến yêu cầu "chỉ gỡ" thành "có thêm", CA hủy giao dịch và đòi đăng nhập lại.

## 6. Hiển thị và audit

- `via` (trong `GET /v1/servers` và `/v1/admin/users/{username}/access`): chủ thể (`user`, `device`, `group:<g>`, `role:<r>`, `everyone`), thêm hậu tố `@server-group:<tên>` hoặc `@tag:<tag>` khi grant nhắm nhóm/tag, vd `role:ops@tag:web`. Nhiều grant cùng principal: ưu tiên theo chủ thể (`user` > `device` > `group` > `role` > `everyone`), rồi grant trực tiếp > nhóm > tag, rồi thứ tự từ điển.
- `/v1/admin/users/{username}/access` trải grant `user`/`device` nhắm nhóm/tag thành một dòng cho mỗi server hiện thuộc mục tiêu; grant `group`/`role`/`everyone` không có ở đây (như trước).
- Audit `cert.issue`: `grant_ids`, `via`, `matched_server_groups` (tên), `matched_server_group_ids` (id — tên có thể được dùng lại sau khi đổi tên), `matched_tags`. `grant.create`/`grant.delete`: `target_type` kèm `server_group_id`/`server_group` hoặc `tag` (khi đó trường `server` rỗng); `grant.delete` ghi thêm `revoked_principals`. Audit thao tác nhóm/tag được ghi từ dữ liệu đọc trước khi ghi, nên lỗi đọc lại sau khi commit không làm mất audit. Sự kiện mới: `server_group.create|update|delete|add_members|remove_member`, `server.tags` (chi tiết ở `api/openapi.yaml`, `AuditEvent.detail`).
- Lọc grant: `GET /v1/admin/grants?target_type=…&server_group_id=…&tag=…&subject_type=everyone`. `server_id` chỉ lọc grant nhắm đúng server đó (không gồm grant nhóm/tag phủ server).

## 7. Endpoint

| Phương thức | Đường dẫn | Ghi chú |
| --- | --- | --- |
| GET | `/v1/admin/server-groups` | danh sách, kèm thành viên và số grant |
| POST | `/v1/admin/server-groups` | `{name, description?, server_ids?}` |
| GET/PUT/DELETE | `/v1/admin/server-groups/{id}` | PUT chỉ đổi `name`/`description`; DELETE xóa grant của nhóm và thu hồi |
| POST | `/v1/admin/server-groups/{id}/members` | `{server_ids}` — cần đăng nhập lại |
| DELETE | `/v1/admin/server-groups/{id}/members/{server_id}` | thu hồi |
| PUT | `/v1/admin/servers/{id}/tags` | `{tags}` thay toàn bộ — đăng nhập lại khi có tag mới |
| GET | `/v1/admin/tags` | tag đang dùng (trên server hoặc trong grant) |
| POST | `/v1/admin/grants` | thêm `target_type`, `server_group_id`, `tag`; `subject_type=everyone` |

## 8. Triển khai và tương thích

- Áp migration `0015` trước rồi mới chạy CA mới. Grant cũ nhận `target_type = 'server'`, không đổi nghĩa.
- **CA cũ trên DB đã có grant loại mới:** ký cert vẫn an toàn — CA cũ bỏ qua grant nhóm/tag (không join được server) và grant `everyone` (không nằm trong các loại chủ thể nó tìm), tức không cấp thêm quyền. Nhưng liệt kê/xóa grant trên CA cũ lỗi 500 khi gặp grant nhóm/tag (`server_id` NULL). Đừng chạy CA cũ song song lâu sau khi đã tạo grant loại mới; rollback: xóa grant nhóm/tag/everyone trước.
- Client cũ (CLI, app) không cần đổi: `via` vẫn là chuỗi, chỉ có thêm giá trị mới. Admin portal cũ hiển thị grant nhóm/tag với `server`/`principal` rỗng cho tới khi cập nhật.
