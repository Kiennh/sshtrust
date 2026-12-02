# Bắt đầu: đăng nhập, đăng ký thiết bị, kết nối

Tài liệu cho người dùng cuối (desktop). Ngôn ngữ: Tiếng Việt · [English](../../en/user/getting-started.md)

SSHTrust cấp cho bạn **chứng chỉ OpenSSH ngắn hạn** sau khi bạn đăng nhập bằng tài khoản công ty (Keycloak) trên một **thiết bị đã được quản trị viên duyệt**. Không cần chép khóa công khai lên server.

## 1. Chuẩn bị

Bạn cần:

- Địa chỉ CA của công ty (`ca_url`, ví dụ `https://trust.example.com`) do quản trị viên cung cấp.
- Tài khoản Keycloak của bạn.
- Binary `sshtrust` cho hệ điều hành của bạn (Windows, macOS, Linux) do quản trị viên hoặc trang phát hành cung cấp. Muốn tự build: `go build -o bin/sshtrust ./cmd/sshtrust`.
- Quyền truy cập vào server đã được quản trị viên cấp trong CA.

Client chỉ cần **một** thông tin là `ca_url`; mọi thứ còn lại (issuer, client_id, mẫu host) tự lấy từ CA.

```bash
sshtrust ca add https://trust.example.com
# hoặc tạm thời: export SSHTRUST_CA_URL=https://trust.example.com
```

## 2. Đăng nhập

```bash
sshtrust login            # mở trình duyệt, đăng nhập Keycloak
sshtrust login --device   # máy không có trình duyệt: dùng mã thiết bị
```

## 3. Đăng ký thiết bị

```bash
sshtrust enroll
sshtrust status           # xem trạng thái thiết bị
```

Thiết bị mới ở trạng thái `pending` và **chưa xin được chứng chỉ**. Báo quản trị viên duyệt thiết bị trong admin portal (màn hình Thiết bị). Khi `status` hiện thiết bị `active` là dùng được.

Trên macOS, lần enroll đầu tiên dùng **Secure Enclave** nếu có; chi tiết ở [macOS](macos.md#khóa-và-secure-enclave).

## 4. Xin chứng chỉ và kết nối

```bash
sshtrust cert             # xin chứng chỉ và nạp vào ssh-agent
sshtrust ssh sshd-1       # tự xin chứng chỉ khi cần rồi chạy ssh
```

Xem hạn và principal của chứng chỉ: `ssh-keygen -L -f ~/.sshtrust/profiles/<tên>/id_ecdsa-cert.pub`. `KeyID` có dạng `<username>@<device-id>`. Khóa phần mềm bị giới hạn TTL (mặc định 1 giờ); hết hạn thì xin lại. Các lệnh dùng hằng ngày: [cli.md](cli.md).

## 5. Gặp lỗi

| Hiện tượng | Nguyên nhân thường gặp |
| --- | --- |
| Trình duyệt không mở được trang đăng nhập | Địa chỉ Keycloak của CA sai hoặc trình duyệt không phân giải được; báo quản trị viên |
| CA trả 401 | Tài khoản/token thiếu quyền với CA (cấu hình Keycloak); báo quản trị viên |
| `cert` bị từ chối, `status` vẫn `pending` | Quản trị viên chưa duyệt thiết bị |
| `cert` thiếu principal của server | Bạn chưa được cấp quyền vào server/account đó, hoặc server `prod` cần khóa phần cứng và MFA |
| Phải đăng nhập lại sau khi CA đổi cấu hình | Client tự xóa token cũ khi CA đổi issuer; chạy `sshtrust login` |
