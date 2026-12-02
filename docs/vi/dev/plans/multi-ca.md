# Nhiều CA trên một client

Mục tiêu: một client (CLI desktop, app macOS, app iOS) kết nối **đồng thời** nhiều CA, ví dụ
`https://trust-dev.wpublishing.io` và `https://trust.wpublishing.io`. Mỗi CA là một **profile** độc lập.
Không đổi API/CA/`internal/api/types.go`: CA vẫn như cũ, thay đổi chỉ ở client.

## Nguyên tắc

1. **Cô lập theo profile.** Mỗi profile có riêng: `ca_url`, đăng nhập (token gắn issuer + client_id), khóa thiết bị
   và `device_id` (enroll riêng ở từng CA, khóa riêng: một CA không thể liên kết hay dùng lại khóa của CA khác),
   chứng chỉ, cache discovery/server, Host CA + KRL. Token và chứng chỉ của profile A không bao giờ gửi tới CA B.
2. **Gộp ở tầng hiển thị.** Danh sách server, chọn server, autocomplete và ssh_config gộp từ mọi profile.
3. **Fail-closed về tin cậy host.** Nếu hai profile có `host_pattern` trùng/chồng nhau thì KHÔNG sinh
   `@cert-authority` cho phần chồng (CA nào cũng ký được host cert cho cùng host) — báo lỗi nêu tên hai profile.
4. **Lỗi từng phần chấp nhận được khi đọc.** Một CA lỗi mạng/5xx khi gộp danh sách: dùng cache của chính nó (đã có
   cơ chế), in cảnh báo, các CA còn lại vẫn chạy. Lệnh ghi (login, enroll, cert, unenroll) luôn nhắm đúng một profile.

## Profile

- Tên: `[a-z0-9][a-z0-9-]{0,31}`; mặc định lấy nhãn đầu của host trong `ca_url` (`trust-dev`, `trust`); trùng thì thêm `-2`.
- Mỗi `ca_url` chỉ một profile (so sánh sau chuẩn hóa: chữ thường, bỏ `/` cuối, bỏ cổng mặc định).
- `ca_url` phải qua đúng luật cũ (https, hoặc http với loopback).

## Desktop CLI (`cmd/sshtrust`, `internal/agent`)

Bố cục thư mục trạng thái (`SSHTRUST_HOME`, mặc định `~/.sshtrust`):

```
~/.sshtrust/profiles.json            {"version":1,"default":"trust","profiles":[{"name":"trust","ca_url":"..."},...]}
~/.sshtrust/profiles/<name>/...      toàn bộ trạng thái hiện tại của một CA (config.json, token, khóa, certs/, discovery.json, ...)
~/.sshtrust/ssh_config               sinh ra từ mọi profile (gộp)
```

Mã hiện có chạy nguyên với `dir = profiles/<name>`; điều cần làm là chọn `dir` theo profile và bảo đảm mọi định danh
ngoài đĩa **duy nhất theo profile** (tài khoản Keychain/Credential Manager của token, nhãn khóa Secure Enclave,
`known_hosts` dùng chung chỉ ghi marker theo profile).

- **Di trú:** trạng thái cũ (một CA, file nằm thẳng trong `~/.sshtrust`) tự chuyển vào `profiles/<tên-suy-ra-từ-ca_url>/`
  ở lần chạy đầu, nguyên tử, giữ quyền file, không mất khóa/token; token ở Keychain và khóa Secure Enclave vẫn dùng
  được sau di trú (test). Lỗi giữa chừng: không để trạng thái nửa vời (làm lại được).
- `SSHTRUST_CA_URL` còn hiệu lực: nếu trùng một profile thì chọn profile đó, nếu chưa có thì tạo profile.
- **Lệnh mới:** `sshtrust ca add <url> [--name N]`, `ca list` (`--json`), `ca remove <name> [--local]` (như `unenroll`
  rồi xóa profile; có xác nhận), `ca default <name>`.
- **Chọn profile:** cờ toàn cục `--ca <tên|url>` hoặc `SSHTRUST_CA`. Lệnh nhắm một CA (`login`, `enroll`, `cert`,
  `status`, `unenroll`, `logout`, `log`): dùng `--ca`, nếu không có thì profile mặc định; chỉ có một profile thì
  chọn nó; nhiều profile mà không có mặc định và không `--ca` → báo lỗi nêu danh sách. `status` không `--ca` thì
  in tất cả.
- **Lệnh gộp:** `servers`, `connect`, `ssh`, `completion`, `sync-config` đọc mọi profile (song song). Bảng server có
  cột CA (ẩn khi chỉ có một profile). `ssh server` trùng tên ở nhiều CA: `--ca` chọn, không có thì picker (TTY) hoặc
  lỗi liệt kê (không TTY). Chứng chỉ vẫn xin từ đúng CA của server được chọn.
- **sync-config:** mỗi profile một nhóm `Host` với `IdentityFile`/`CertificateFile` của chính nó; `known_hosts` theo
  từng profile, luật ở "Nguyên tắc 3".
- Thông điệp tiếng Việt; `help`, `completion`, README/doc cập nhật.

## App iOS (`apple/ios`)

- Danh sách profile trong Settings (`ca_url`, tên hiển thị, id nội bộ ổn định); thêm/xóa/đổi tên; profile đang chọn.
- Mọi thứ hiện đang khóa theo `settings.caURL` thành khóa theo profile: token (`BoundTokenStore` đã gắn caURL),
  khóa thiết bị + `deviceID`, `ServerCache`, discovery cache, ghim Host CA (`pins` đã theo CA), lịch sử lệnh nếu có.
- Màn hình server gộp mọi profile (nhóm theo CA); mở terminal/xuất cert dùng đúng profile của server.
- ManagedConfig: giữ `ca_url`; thêm `ca_urls` (mảng) — profile do MDM cấp không xóa/sửa được.
- Di trú: cấu hình một CA cũ thành profile đầu tiên, không mất đăng nhập/khóa.

## App macOS (`apple/macos`)

Làm sau khi CLI xong: `CLIBackend` gọi CLI với `--ca`, giao diện chọn/ gộp profile, Settings quản lý profile,
`ConfigFile` đọc bố cục mới (`profiles.json`), `SSHAgent`/Secure Enclave theo profile.

## Kiểm thử bắt buộc

- Hai CA giả lập (httptest) với issuer/client_id/host_pattern khác nhau: login/enroll/cert độc lập, token không rò chéo.
- Di trú từ trạng thái cũ; `host_pattern` chồng → từ chối; một CA chết → CA kia vẫn liệt kê được; tên server trùng.
- `make lint test`; Swift `swift test` ở package tương ứng.
