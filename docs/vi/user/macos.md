# Client macOS và Apple

Ngôn ngữ: Tiếng Việt · [English](../../en/user/macos.md)

Trên macOS bạn có thể dùng CLI `sshtrust` (xem [getting-started.md](getting-started.md)) hoặc app menu bar. App iOS dùng chung `SSHTrustKit`. Hướng dẫn dựng và chạy các app Apple: [`apple/README.md`](../../../apple/README.md), [`apple/ios/README.md`](../../../apple/ios/README.md).

## Lưu token

Token Keycloak lưu trong **Keychain đăng nhập** (item `sshtrust`, qua `/usr/bin/security`, không cần cgo hay ký mã). Nếu Keychain không dùng được (khóa, phiên SSH, CI) thì tự rơi về `~/.sshtrust/profiles/<tên>/token.json` (0600). `sshtrust logout` xóa cả hai và kết thúc phiên SSO; app macOS/iOS đăng xuất theo cách tương tự.

## Thông tin thiết bị

`enroll` gửi phiên bản macOS (`sw_vers`) và số serial phần cứng (`ioreg`) cho CA để quản trị viên đối chiếu khi duyệt.

## ssh-agent

Chứng chỉ được nạp vào `ssh-agent` của launchd (`SSH_AUTH_SOCK`) kèm thời hạn bằng thời hạn chứng chỉ; đồng thời ghi `~/.sshtrust/profiles/<tên>/id_ecdsa-cert.pub` cho `ssh -i`. Kiểm tra:

```bash
ssh-keygen -L -f ~/.sshtrust/profiles/<tên>/id_ecdsa-cert.pub    # KeyID, principal, hạn
```

## Khóa và Secure Enclave

- Khi enroll lần đầu, CLI dùng **Secure Enclave** (`key_protection: secure_enclave`) nếu tìm thấy binary phụ `sshtrust-se` cạnh `sshtrust` (dựng bằng `apple/macos/build-helper.sh`, không cần Developer ID). Thiếu binary hoặc máy không có Secure Enclave thì rơi về khóa **phần mềm** (`software`, TTL bị giới hạn bởi `policy.software_key_*`) kèm một dòng thông báo. Đặt `SSHTRUST_KEY_PROTECTION=software` để tắt.
- Thiết bị đã enroll giữ nguyên loại khóa; muốn đổi thì `sshtrust unenroll` (thu hồi thiết bị ở CA rồi xóa cả khóa trong chip) rồi enroll lại (thiết bị mới cần admin duyệt).
- Khóa trong chip không xuất được: `sshtrust ssh` chạy `ssh` như tiến trình con kèm ssh-agent tạm, và **mỗi kết nối hiện một hộp Touch ID**. `ssh -i` và `sshtrust sync-config` không dùng được với loại khóa này.
- CA hiện chưa có bộ xác minh attestation nên mọi thiết bị bị đối xử như khóa phần mềm (chưa vào được server `prod` trừ khi quản trị viên xác nhận phần cứng thủ công). Chi tiết: [keys.md](../dev/keys.md).
