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

Quy tắc phối hợp: hai agent ghi mã không chạy song song trên cùng thư mục; cần đổi ngoài vùng thì báo lead.

## Commit (agent tự commit để lưu vết; không push)

- **Xong việc thì agent tự commit** phần mình đã sửa, sau khi kiểm tra của vùng mình qua (Go: `make lint test`; `web/admin`: `npm run lint && npm test && npm run build`). Kiểm tra đỏ thì không commit, báo lead. Không push; push và PR do lead hoặc người dùng quyết định.
- **Sửa lỗi là commit riêng**, không `--amend`, không squash vào commit tính năng trước đó. Lỗi từ rà soát bảo mật, test đỏ hay bug: mỗi mục (hoặc nhóm cùng nguyên nhân) một commit; message nêu mã phát hiện và cách sửa (vd `Node: dừng khi RevokedKeys nằm trong khối Match (H1)`). Tính năng mới và sửa lỗi không chung commit.
- **Chỉ commit file của mình, theo đường dẫn**: `git add <đường-dẫn>` rồi `git commit <đường-dẫn> -m ...`. Cấm `git add -A`/`git add .`, `git commit -a`, `--amend`, rebase, reset, `checkout --`, `stash`, hoặc bất cứ lệnh nào làm mất hay gộp thay đổi chưa commit của người khác.
- **File đã có thay đổi chưa commit không phải của mình** (xem `git diff <file>` trước khi add): không commit file đó, báo lead (cắt từng hunk dễ nhầm). Gặp `index.lock` thì chờ vài giây rồi thử lại, đừng xóa file lock.
- **Message**: tiếng Việt, dạng `<Vùng>: <mô tả ngắn>` như lịch sử (vd `CA: ...`, `Node: ...`, `Admin portal: ...`), thân commit giải thích vì sao khi không hiển nhiên. Thêm dòng attribution theo quy ước harness nếu có.
- **Báo cáo cuối** liệt kê hash và tiêu đề từng commit (`git log --oneline -n`), việc nào chưa commit và vì sao.
- Agent chỉ đọc (`security-reviewer`) không commit. `ops-runner` chỉ commit sửa định dạng/đồng bộ tài liệu mình đã làm, mỗi loại một commit `Định dạng: ...` / `Tài liệu: ...`. File dùng chung (`CLAUDE.md`, `README.md` gốc, `.claude/`) do lead commit.
