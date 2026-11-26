# SSHTrust — ghi chú cho agent

- Go module `github.com/evgcorp/sshtrust`, Go 1.26. Kiểm tra trước khi commit: `make lint test`.
- Ngôn ngữ thông điệp người dùng (CLI) và tài liệu: tiếng Việt. Code, tên biến, comment kỹ thuật: tiếng Anh.
- Khóa thống nhất: ECDSA P-256 (`ecdsa-sha2-nistp256`) — Secure Enclave không hỗ trợ Ed25519.
- `KeyID` của chứng chỉ luôn là `<preferred_username>@<device-id>`; sshd log dựa vào định dạng này.
- Mọi thay đổi chính sách cấp quyền nằm trong `internal/policy` và phải có test.
- Không đưa khóa CA vào repo; dev dùng `make dev-keys` (thư mục `deploy/dev-secrets/` bị ignore).
- Proof-of-possession: thông điệp ký định nghĩa trong `internal/api/types.go` (`EnrollMessage`, `SignMessage`); đổi định dạng = tăng hậu tố `-v1`.
- Phương án kỹ thuật: https://claude.ai/artifact/6XQeXz6wVwrmf8A5A4gxWV
