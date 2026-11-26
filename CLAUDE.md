# SSHTrust — ghi chú cho agent

- Go module `github.com/evgcorp/sshtrust`, Go 1.26. Kiểm tra trước khi commit: `make lint test`.
- Ngôn ngữ thông điệp người dùng (CLI) và tài liệu: tiếng Việt. Code, tên biến, comment kỹ thuật: tiếng Anh.
- Khóa thống nhất: ECDSA P-256 (`ecdsa-sha2-nistp256`) — Secure Enclave không hỗ trợ Ed25519.
- `KeyID` của chứng chỉ luôn là `<preferred_username>@<device-id>`; sshd log dựa vào định dạng này.
- Mọi thay đổi chính sách cấp quyền nằm trong `internal/policy` và phải có test.
- Không đưa khóa CA vào repo; dev dùng `make dev-keys` (thư mục `deploy/dev-secrets/` bị ignore).
- Proof-of-possession: thông điệp ký định nghĩa trong `internal/api/types.go` (`EnrollMessage`, `SignMessage`); đổi định dạng = tăng hậu tố `-v1`.
- Phương án kỹ thuật: https://claude.ai/artifact/6XQeXz6wVwrmf8A5A4gxWV

## Team agents (`.claude/agents/`)

Lead (phiên chính) điều phối; mỗi agent sở hữu một vùng thư mục, không sửa file ngoài vùng của mình.

| Agent | Model | Sở hữu | Ghi chú |
| --- | --- | --- | --- |
| `ca-backend` | opus | `internal/{ca,authn,policy,registry,server,api,config}`, `cmd/sshtrust-ca`, `migrations`, `api/openapi.yaml` | Chủ hợp đồng API; chỉ agent này sửa `internal/api/types.go` và `openapi.yaml` |
| `gateway-dev` | opus | `gateway` | Ghi phiên prod, fail-closed |
| `security-reviewer` | opus | chỉ đọc | Rà soát sau thay đổi ở ca/policy/server/api/authn/agent |
| `desktop-client` | sonnet | `cmd/sshtrust`, `internal/agent` | Windows/macOS/Linux, TPM, Secure Enclave |
| `node-devops` | sonnet | `cmd/sshtrust-node`, `deploy`, `Dockerfile`, `Makefile`, `.github` | |
| `admin-portal` | sonnet | `web/admin` | Chỉ gọi endpoint có trong `openapi.yaml` |
| `mobile-dev` | sonnet | `apple/` (Swift package `SSHTrustKit`, app macOS), `mobile/ios`, `mobile/android` | Một nền tảng mỗi lượt; PoP phải khớp test vector `internal/api/testdata/pop_vectors.json`. Khóa phần mềm, chỉ dùng nội bộ (chưa có Apple Developer account) |
| `test-engineer` | haiku | chỉ `*_test.go`, `testdata` | Không sửa mã production |
| `ops-runner` | haiku | không sở hữu thư mục | Chạy `make lint test`/`clients`, đo coverage, sửa định dạng cơ học; không sửa logic |

Nguyên tắc chọn model: logic mật mã/chính sách/thiết kế hệ thống → opus; cài đặt tính năng thông thường → sonnet; viết test, chạy lệnh, việc lặp lại dễ → haiku. Test do haiku viết mà lộ bug ở mã bảo mật thì giao lại cho `ca-backend` (opus) sửa và `security-reviewer` xem.

Quy tắc phối hợp: hai agent ghi mã không chạy song song trên cùng thư mục; cần đổi ngoài vùng thì báo lead; agent không commit/push, lead commit sau `make lint test`.
