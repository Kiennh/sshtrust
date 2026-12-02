# Dùng hằng ngày với `sshtrust`

Ngôn ngữ: Tiếng Việt · [English](../../en/user/cli.md)

```bash
sshtrust servers                 # server mình được vào (tên, env, account, cần MFA?)
sshtrust connect                 # chọn server/account bằng bộ chọn: gõ để lọc, ↑/↓, Enter
sshtrust ssh sshd-1              # hoặc: sshtrust ssh ubuntu-dev@sshd-1 -- -L 8080:localhost:80
sshtrust cert -s sshd-1:ubuntu-dev   # chỉ xin chứng chỉ, không mở ssh
sshtrust log                     # lịch sử truy cập của mình
```

`sshtrust ssh` tự xin chứng chỉ khi thiếu hoặc sắp hết hạn, rồi chạy `ssh` thật.

## Autocomplete

Tên lệnh, cờ, server, account; đọc cache cục bộ nên nhanh, không gọi mạng.

```bash
source <(sshtrust completion bash)          # bash; thêm vào ~/.bashrc
sshtrust completion zsh > "${fpath[1]}/_sshtrust"   # zsh
sshtrust completion fish > ~/.config/fish/completions/sshtrust.fish
sshtrust completion powershell | Out-String | Invoke-Expression   # PowerShell
```

## Dùng `ssh <tên-server>.sshtrust` thuần OpenSSH

Kèm autocomplete của shell cho `ssh`. Hậu tố `.sshtrust` để alias không bao giờ trùng host thật (ví dụ `ssh sshd-1.sshtrust`).

```bash
sshtrust sync-config --install
```

Lệnh hỏi xác nhận, sao lưu `~/.ssh/config`, thêm `Include ~/.sshtrust/ssh_config` ở đầu file; từ chối nếu một `Host` có sẵn trùng alias. Chứng chỉ không tự gia hạn theo cách này; hết hạn thì chạy `sshtrust cert -s <server>`.

## Đăng xuất và quên thiết bị

- `sshtrust logout`: xóa token cục bộ, thu hồi refresh token và mở trình duyệt để kết thúc phiên SSO Keycloak (lần `login` sau sẽ hỏi lại mật khẩu). Máy không có trình duyệt: `sshtrust logout --local`.
- `sshtrust unenroll`: thu hồi thiết bị ở CA rồi xóa khóa cục bộ (`--yes` bỏ hỏi, `--local` chỉ xóa cục bộ). Enroll lại tạo thiết bị mới cần quản trị viên duyệt lại.

## Nhiều CA

Một máy dùng được nhiều CA: xem [multi-ca.md](multi-ca.md).
