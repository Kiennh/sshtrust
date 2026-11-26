# sshtrust-node trên server (prod)

`sshtrust-node` là binary tĩnh, tùy chọn: server chỉ cần OpenSSH + cấu hình. Node **không giữ khóa CA**; nó chỉ kéo
User CA, KRL (mỗi phút), danh sách principals và (tùy chọn) gửi log đăng nhập về CA. CA hoặc Keycloak sập thì node
giữ nguyên mọi file đang có (không xóa KRL hay principals).

## Cài đặt

```bash
install -m 0755 sshtrust-node /usr/local/bin/sshtrust-node
install -m 0644 deploy/sshtrust-node.service /etc/systemd/system/
install -m 0644 deploy/sshd/sshtrust.conf /etc/ssh/sshd_config.d/sshtrust.conf   # sshd đọc từ /etc/ssh/sshtrust
systemctl daemon-reload && systemctl enable --now sshtrust-node
```

## Biến môi trường (hoặc cờ tương ứng)

| Biến | Cờ | Ý nghĩa |
| --- | --- | --- |
| `SSHTRUST_CA_URL` | `-ca` | URL gốc của CA, bắt buộc `https://` |
| `SSHTRUST_USER_CA_FINGERPRINT` | `-user-ca-fingerprint` | Ghim User CA (`ssh-keygen -l -f user_ca.pub`) |
| `SSHTRUST_TOKEN_URL` | `-token-url` | Token endpoint Keycloak (`.../realms/<realm>/protocol/openid-connect/token`) |
| `SSHTRUST_CLIENT_ID` | `-client-id` | Client ID của node, ví dụ `sshtrust-node-db1-prod` |
| `SSHTRUST_CLIENT_SECRET_FILE` | `-client-secret-file` | File chứa secret (đọc lại mỗi lần xin token nên xoay secret không cần restart) |
| `SSHTRUST_CLIENT_SECRET` | (không có cờ) | Secret trực tiếp; chỉ cho dev/container. Không có cờ dòng lệnh vì lộ qua `ps` |
| `SSHTRUST_SERVER` | `-server` | Tên server trong CA mà host này là. Bắt buộc nếu CA liệt kê hơn một server cho client (bình thường CA ràng buộc `node_client` 1-1 nên chỉ có một) |
| `SSHTRUST_SHIP_LOGINS` | `-ship-logins` | `1` = gửi log đăng nhập về CA (mặc định tắt) |
| `SSHTRUST_JOURNAL_UNIT` | `-journal-unit` | Unit sshd trong journald (mặc định `ssh`; RHEL: `sshd`) |
| `SSHTRUST_AUTH_LOG` | `-auth-log` | Đọc file syslog thay vì journald, ví dụ `/var/log/auth.log` |
| `SSHTRUST_INSECURE_DEV` | `-insecure-dev` | CHỈ DEV: cho phép `http://` |

Đồng bộ principals bật khi đủ ba thứ `-token-url`, `-client-id` và secret; thiếu một thứ thì node thoát với lỗi cấu hình
(không chạy nửa vời). `-ship-logins` bắt buộc phải có cấu hình đó.

## Service account Keycloak

Mỗi node một client riêng: confidential, chỉ bật **Service accounts** (tắt Standard flow và Direct access grants), có mapper
audience `sshtrust-ca`. Trong CA: server có `node_client` = client ID này (API `/v1/admin/servers`), và (khuyến nghị)
mục `policy.hosts` ghim `subject`. Node nhận principal từ `GET /v1/node/principals` và gửi sự kiện tới `POST /v1/node/events`.

## Quyền file

| Đường dẫn | Chủ / quyền | Ghi chú |
| --- | --- | --- |
| `/etc/sshtrust/node-client-secret` | `root:root` `0600` | Secret của node. Node cảnh báo nếu group/others đọc được |
| `/etc/ssh/sshtrust/` | `root:root` `0755` | Thư mục duy nhất node được ghi (unit dùng `ProtectSystem=strict`) |
| `.../user_ca.pub`, `revoked.krl` | `0644` | Ghi atomic (file tạm + rename); sshd đọc lại ở mỗi kết nối nên không cần reload |
| `.../principals/<account>` | `0644` | Mỗi dòng một principal (`<server>:<account>`) |
| `.../principals/.managed` | `0644` | Danh sách account do node tạo. **Node chỉ xóa/ghi đè file có trong danh sách này**; file do người vận hành viết tay được giữ nguyên (và node báo lỗi nếu CA cấp quyền cho account đó) |
| `.../ship.state` | `0600` | Vị trí đã gửi tới đâu (khởi động lại không gửi lặp/không mất) |
| `.../revoked.krl.state` | `0600` | Phiên bản KRL đã áp dụng (chống lùi) |

**Principal không bao giờ được gộp giữa các server** (một principal `<server>:<account>` là thứ gắn cert với server; gộp thì cert của server dev đăng nhập được server prod). Quy tắc:

- CA trả hơn một server mà `-server` rỗng: node báo lỗi, **giữ nguyên mọi file** (với `-once` thoát mã 1).
- `-server` đặt mà CA có liệt kê server khác nhưng không có tên đó (gõ sai hoặc CA đổi gán): lỗi, giữ nguyên file. CA trả danh sách server **rỗng** thì coi là "node không phục vụ server nào": file do node tạo bị xóa (thu hồi có hiệu lực).
- Cùng một tên server xuất hiện hai lần: lỗi. Principal không bắt đầu bằng `<tên server>:` bị bỏ và ghi log lỗi.

Hành vi principals: tên account phải khớp `^[a-z_][a-z0-9_-]{0,31}$` và principal `<server>:<account>` ký tự an toàn, nếu
không bị bỏ qua và ghi log lỗi. Lỗi mạng, HTTP hoặc JSON hỏng thì **giữ nguyên** file hiện có. Khi CA trả thành công mà account
không còn principal nào thì file của account đó bị xóa (thu hồi quyền có hiệu lực ở lần đồng bộ kế tiếp, tối đa ~1 phút).
File đã có sẵn trước khi dùng node (viết tay) phải được xóa/đổi tên để node tiếp quản.

## Gửi log đăng nhập

Bật `LogLevel VERBOSE` trong sshd (đã có trong `deploy/sshd/sshtrust.conf`) để dòng đăng nhập có `ID <key_id> (serial N) CA ...`.
Node đọc:

- **journald (khuyến nghị):** `journalctl -u ssh -f -o json`. Thời gian và unit do journald gán, người dùng cục bộ không giả mạo được. Chạy
  node với root hoặc nhóm `systemd-journal`.
- **file:** `-auth-log /var/log/auth.log` (rsyslog; nhận cả dấu thời gian RFC 3339 và dạng truyền thống). Chạy root hoặc nhóm `adm`.
  Người dùng cục bộ có thể ghi dòng giả vào syslog (`logger -t sshd`); CA chỉ đánh dấu `verified` khi serial khớp chứng chỉ nó đã cấp.
  Log xoay vòng (đổi inode hoặc cắt) được xử lý; cắt tại chỗ (copytruncate) chỉ phát hiện ở lần poll kế tiếp (1 giây).

Chỉ đăng nhập bằng **chứng chỉ** được báo là `login`; khóa thường/mật khẩu bị bỏ qua. Đăng nhập thất bại được báo là `login_failed`. Sự kiện được gửi
theo lô ≤ 200; CA không với tới được thì node giữ lô và thử lại với backoff (2 giây tăng tới 5 phút), hàng đợi tối đa 10 000 sự kiện trong bộ nhớ (đầy thì
dừng đọc log, log vẫn là nguồn gốc nên không mất). Đăng nhập thất bại **không kèm chứng chỉ** (nhiễu từ máy quét) được gộp: lặp lại cùng (account, IP) trong 1 phút chỉ gửi một sự kiện (schema không có trường đếm nên số lần lặp chỉ ghi vào log của node), và tối đa 60 sự kiện loại này mỗi phút. Đăng nhập thành công và thất bại có chứng chỉ không bao giờ bị giới hạn. Việc này chạy tách biệt: không bao giờ chặn sshd hay đồng bộ KRL/principals.
Lần chạy đầu chỉ gửi từ thời điểm bật, không gửi lại lịch sử.

Kiểm tra: `journalctl -u sshtrust-node -f` (log JSON: `login events sent`, `principals updated`, ...).

## Giới hạn login_failed: chỉ miễn cho CA tin cậy

Đăng nhập thất bại chỉ không bị gộp/giới hạn khi `ca_fingerprint` của chứng chỉ nằm trong `user_ca.pub` mà node đã đồng bộ (đọc lại khi file đổi, ví dụ khi xoay CA). Kẻ tấn công tự ký chứng chỉ bằng CA lạ (mỗi lần một serial/key_id mới) bị xử lý như thất bại thường: gộp theo (account, IP), tối đa 60 sự kiện/phút, và node **bỏ** `key_id`, `serial`, `ca_fingerprint` khỏi sự kiện đó (giá trị do kẻ tấn công chọn).

## Xử lý sự cố: `-server` không khớp CA

Log ERROR mỗi chu kỳ (mặc định mỗi phút), ví dụ:

```
principals sync failed: principals: -server / SSHTRUST_SERVER is "prod-1" but the CA lists only [dev-1] for this client ...
```

Nghĩa là CA đang gắn client của node này với server khác (admin đã gán lại `node_client`) hoặc `-server` gõ sai. Trong lúc đó node **không cập nhật principals**: file hiện có giữ nguyên, nên thu hồi quyền ở CA chưa tới được host này. Xử lý: (1) sửa `SSHTRUST_SERVER` cho đúng tên server trong CA rồi `systemctl restart sshtrust-node`; hoặc (2) nhờ admin gán lại `node_client` về đúng server (`PUT /v1/admin/servers/<id>`). Nếu host này thực sự không còn phục vụ server nào, CA trả danh sách rỗng và node tự xóa file principals do nó tạo.

## Nâng cấp DB CA (dev)

DB dev có sẵn từ trước không nhận migration mới (Postgres chỉ chạy `initdb` khi volume trống). Chạy `make migrate`: áp các `migrations/*.sql` chưa áp, ghi bảng `schema_migrations`, chạy lại an toàn; DB cũ chưa có bảng này được nhận diện qua bảng/index của 0001-0005. Migration 0005 (unique `node_client`) dừng và liệt kê các server trùng `node_client`; sửa bằng `UPDATE servers SET node_client = '' WHERE name = '<server>';` rồi chạy lại. Prod: áp bằng công cụ migrate của bạn theo đúng thứ tự file.
