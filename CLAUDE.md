# SSHTrust — ghi chú cho agent

- Go module `github.com/evgcorp/sshtrust`, Go 1.26. Kiểm tra trước khi commit: `make lint test`.
- Ngôn ngữ thông điệp người dùng và tài liệu: hỗ trợ `vi` + `en` theo `docs/i18n.md`; catalog gốc là tiếng Việt, mặc định runtime là `en`. Code, tên biến, comment kỹ thuật: tiếng Anh.
- Tài liệu: `docs/{vi,en}/{user,admin,dev}` (mục lục `docs/README.md`). Tiếng Việt là bản gốc; đổi hành vi thì sửa bản `vi` trước rồi cập nhật bản `en` cùng đường dẫn. `README.md`/`README.en.md` chỉ giới thiệu tính năng và roadmap, không chứa chi tiết kỹ thuật.
- Khóa thống nhất: ECDSA P-256 (`ecdsa-sha2-nistp256`) — Secure Enclave không hỗ trợ Ed25519. Các loại khóa, attestation, luật `prod`: `docs/vi/dev/keys.md` (tài liệu gốc; đổi hành vi thì sửa ở đó trước).
- `KeyID` của chứng chỉ luôn là `<preferred_username>@<device-id>`; sshd log dựa vào định dạng này. Chứng chỉ workload (CI/agent AI) dùng `wl-<workload>@<fp16>` (cùng dạng `<tên>@<mã>`), xem `docs/vi/dev/plans/agent-clients.md`.
- Mọi thay đổi chính sách cấp quyền nằm trong `internal/policy` và phải có test.
- Không đưa khóa CA vào repo; dev dùng `make dev-keys` (thư mục `deploy/dev-secrets/` bị ignore).
- Proof-of-possession: thông điệp ký định nghĩa trong `internal/api/types.go` (`EnrollMessage`, `SignMessage`); đổi định dạng = tăng hậu tố `-v1`.
- Phương án kỹ thuật: https://claude.ai/artifact/6XQeXz6wVwrmf8A5A4gxWV

## Team agents (`.claude/agents/`)

Lead (phiên chính) điều phối; mỗi agent sở hữu một vùng thư mục, không sửa file ngoài vùng của mình.

| Agent | Model | Sở hữu | Ghi chú |
| --- | --- | --- | --- |
| `ca-backend` | opus | `internal/{ca,authn,policy,registry,server,api,config,keycloakadmin}`, `cmd/sshtrust-ca`, `migrations`, `api/openapi.yaml` | Chủ hợp đồng API; chỉ agent này sửa `internal/api/types.go` và `openapi.yaml` |
| `gateway-dev` | opus | `gateway` | Ghi phiên prod, fail-closed |
| `security-reviewer` | opus | chỉ đọc | Rà soát sau thay đổi ở ca/policy/server/api/authn/agent |
| `desktop-client` | sonnet | `cmd/sshtrust`, `internal/agent` | Windows/macOS/Linux, TPM, Secure Enclave |
| `node-devops` | sonnet | `cmd/sshtrust-node`, `internal/node`, `deploy`, `Dockerfile`, `Makefile`, `.github` | |
| `admin-portal` | sonnet | `web/admin` | Chỉ gọi endpoint có trong `openapi.yaml` |
| `mobile-dev` | sonnet | `apple/` (Swift package `SSHTrustKit`, app macOS), `mobile/ios`, `mobile/android` | Một nền tảng mỗi lượt; PoP phải khớp test vector `internal/api/testdata/pop_vectors.json`. Khóa phần mềm, chỉ dùng nội bộ (chưa có Apple Developer account) |
| `test-engineer` | haiku | chỉ `*_test.go`, `testdata` | Không sửa mã production |
| `ops-runner` | haiku | không sở hữu thư mục | Chạy `make lint test`/`clients`, đo coverage, sửa định dạng cơ học; không sửa logic |
| `committer` | haiku | không sở hữu thư mục | Chỉ commit theo "Yêu cầu commit" (xác minh diff, chạy kiểm tra, commit riêng từng yêu cầu); không sửa mã, không push |

Nguyên tắc chọn model: logic mật mã/chính sách/thiết kế hệ thống → opus; cài đặt tính năng thông thường → sonnet; viết test, chạy lệnh, việc lặp lại dễ → haiku. Test do haiku viết mà lộ bug ở mã bảo mật thì giao lại cho `ca-backend` (opus) sửa và `security-reviewer` xem.

Quy tắc phối hợp: hai agent ghi mã không chạy song song trên cùng thư mục; cần đổi ngoài vùng thì báo lead.

## Commit (agent `committer` thực hiện, để lưu vết; không push)

Agent ghi mã **không tự commit**: subagent không gọi được agent khác, nên việc commit đi qua lead và agent `committer` (haiku, chỉ có Read/Grep/Glob/Bash, không sửa được file).

- **Quy trình:** agent ghi mã xong việc và kiểm tra của vùng mình qua → kết thúc báo cáo bằng khối **"Yêu cầu commit"** → lead giao nguyên khối đó cho `committer` → `committer` xác minh diff, chạy kiểm tra, tạo commit rồi báo hash. Lead đọc `git log --oneline` để xác nhận trước khi nói với người dùng là đã commit.
- **Mẫu "Yêu cầu commit"** (mỗi nhóm thay đổi một mục; thứ tự mục = thứ tự commit):
  ```
  Yêu cầu commit
  1. Vùng: Node | Loại: tính năng | sửa lỗi (H1)
     Đường dẫn: deploy/install-node.sh deploy/installtest/ ...
     Message: <tiêu đề> + <thân tùy chọn>
     Kiểm tra đã chạy: make lint test → xanh
  ```
- **Sửa lỗi là commit riêng**, không `--amend`, không squash vào commit tính năng trước đó. Lỗi từ rà soát bảo mật, test đỏ hay bug: mỗi mục (hoặc nhóm cùng nguyên nhân) một mục "Yêu cầu commit" riêng; message nêu mã phát hiện và cách sửa (vd `Node: dừng khi RevokedKeys nằm trong khối Match (H1)`). Tính năng mới và sửa lỗi không chung commit.
- **Kiểm tra trước khi commit:** Go `make lint test`; `web/admin` `npm run lint && npm test && npm run build`; chỉ `.md` thì không cần. Đỏ thì không commit, báo lại cho agent/lead.
- **Phạm vi:** `committer` chỉ commit đúng đường dẫn trong yêu cầu, qua `git add -- <đường-dẫn>` và `git commit -m ... -- <đường-dẫn>`. Cấm `add -A`/`add .`, `commit -a`, `--amend`, rebase, reset, `checkout --`, `stash`, `clean`, push. File đã có thay đổi chưa commit không thuộc yêu cầu (của người dùng hay phiên khác): không commit file đó, báo lại; không cắt từng hunk. Không bao giờ thêm `.env`, khóa, `deploy/dev-secrets/`, `deploy/.generated/`.
- **Message:** tiếng Việt, dạng `<Vùng>: <mô tả ngắn>` như lịch sử (vd `CA: ...`, `Node: ...`, `Admin portal: ...`), thân giải thích vì sao khi không hiển nhiên. Dòng `Co-Authored-By` theo quy ước attribution của harness do bên yêu cầu ghi vào message; `committer` giữ nguyên, không tự thêm.
- **Không push** (push và PR do lead hoặc người dùng quyết định). `security-reviewer` chỉ đọc, không có yêu cầu commit. File dùng chung (`CLAUDE.md`, `README.md` gốc, `.claude/`) do lead yêu cầu commit.
