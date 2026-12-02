# Dùng nhiều CA trên một máy

Ngôn ngữ: Tiếng Việt · [English](../../en/user/multi-ca.md)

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

## Cách chọn CA

- Lệnh làm việc với một CA (`login`, `enroll`, `cert`, `status`, `unenroll`, `logout`, `log`) chọn CA theo thứ tự: `--ca <tên|url>`, biến `SSHTRUST_CA`, biến `SSHTRUST_CA_URL` (chỉ chọn profile có địa chỉ đó; không bao giờ tạo profile, CA chưa có thì báo lỗi kèm `ca add`), CA mặc định. Có đúng một CA thì dùng nó; có nhiều CA mà không có mặc định thì báo lỗi kèm danh sách.
- `servers`, `connect`, `ssh`, `status` (không `--ca`) và `sync-config` đọc mọi CA (`--ca` hoặc `SSHTRUST_CA` thu hẹp về một CA); một CA lỗi mạng được báo rồi bỏ qua, các CA còn lại vẫn chạy.
- `~/.sshtrust/ssh_config` có một nhóm `Host` cho mỗi CA với khóa và `known_hosts` riêng. Server trùng tên giữa hai CA không có `Host` trong ssh_config; dùng `sshtrust ssh --ca <CA> <server>`.
- Hai CA có `host_pattern` chồng nhau bị từ chối (không ghi Host CA cho phần chồng, `ca add` không thêm CA đó, `sync-config` dừng); thông báo nêu tên hai CA.

## Nâng cấp từ bản một-CA

Trạng thái của bản một-CA cũ (file nằm thẳng trong `~/.sshtrust`) được chuyển vào `profiles/<tên>/` ở lần chạy đầu, không mất khóa hay token; chạy lại `sshtrust sync-config` để cập nhật `ssh_config`. Ngoại lệ: nếu `config.json` cũ không có `ca_url` nhưng có `SSHTRUST_CA_URL`, lần di trú đó lấy địa chỉ từ biến môi trường để tạo profile; ngoài di trú, biến môi trường không bao giờ tạo profile.

Thiết kế: [plans/multi-ca.md](../dev/plans/multi-ca.md).
