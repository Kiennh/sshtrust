# Kiến trúc và cấu trúc mã nguồn

Tài liệu cho người phát triển. Ngôn ngữ: Tiếng Việt · [English](../../en/dev/architecture.md)

## 1. Các thành phần

```
 Người dùng ──► Client (CLI / app macOS / app iOS) ──► CA (sshtrust-ca) ──► Vault (khóa CA)
                    │  đăng nhập OIDC                     │  Registry (PostgreSQL)
                    ▼                                     ▼
                Keycloak  ◄──── Admin portal ────────────┘
                                                          ▲
 Server SSH: sshd + sshtrust-node ─────────────────────────┘ (User CA, KRL, principals, host cert, log đăng nhập)
```

- **CA (`sshtrust-ca`)**: xác minh access token Keycloak, kiểm tra thiết bị (proof-of-possession), áp chính sách, rồi nhờ Vault (hoặc `LocalIssuer` ở dev) ký chứng chỉ OpenSSH ngắn hạn. CA stateless, chạy nhiều bản sau load balancer.
- **Device Registry**: thiết bị, grant, server, lịch sử chứng chỉ, audit (Memory cho test, PostgreSQL cho thật).
- **Client**: giữ khóa thiết bị, đăng nhập Keycloak (PKCE hoặc Device Grant), xin chứng chỉ, nạp vào ssh-agent.
- **`sshtrust-node`**: chạy trên server SSH, đồng bộ User CA, KRL (thu hồi) và principals cho `sshd`; xin host certificate; tùy chọn gửi log đăng nhập về CA.
- **Admin portal**: giao diện quản trị; chỉ gọi `/v1/admin/*` bằng token của client admin portal.

Sơ đồ luồng chi tiết từng thao tác: [flows/](flows/README.md).

## 2. Cấu trúc thư mục

| Thư mục | Nội dung |
| --- | --- |
| `cmd/sshtrust-ca` | SSH CA + Device Registry API |
| `cmd/sshtrust` | Client desktop (Windows/macOS/Linux): `login`, `enroll`, `cert`, `ssh`, `connect`, `status`... |
| `cmd/sshtrust-node` | Agent trên server: đồng bộ User CA, KRL và principals cho `sshd`; tùy chọn gửi log đăng nhập về CA (xem [`deploy/README-node.md`](../../../deploy/README-node.md)) |
| `internal/ca` | Ký chứng chỉ (LocalIssuer dev, VaultIssuer prod), sinh KRL |
| `internal/authn` | Xác minh access token Keycloak |
| `internal/policy` | Nhóm Keycloak → principal, TTL, step-up MFA, giới hạn khóa phần mềm |
| `internal/registry` | Thiết bị + lịch sử cert (Memory, PostgreSQL) |
| `internal/server` | HTTP API |
| `internal/api` | Kiểu dữ liệu dùng chung + proof-of-possession |
| `internal/agent` | Logic client: keystore, OIDC login (PKCE / Device Grant), ssh-agent |
| `migrations` | Schema PostgreSQL |
| `configs` | Cấu hình CA mẫu (dev, prod) |
| `deploy` | docker-compose dev, realm Keycloak dev, Vault, sshd, systemd |
| `api/openapi.yaml` | Đặc tả API (hợp đồng giữa CA và mọi client) |
| `apple` | Swift package `SSHTrustKit`, app macOS, app iOS ([`apple/README.md`](../../../apple/README.md)) |
| `mobile/ios`, `mobile/android` | Thiết kế app mobile (Android chưa có mã) |
| `gateway` | SSH gateway ghi phiên (chưa cài đặt; [`gateway/README.md`](../../../gateway/README.md)) |
| `web/admin` | Admin portal ([`web/admin/README.md`](../../../web/admin/README.md)) |
| `docs` | Tài liệu này |

## 3. Quy ước quan trọng

Đầy đủ ở `CLAUDE.md`; những điểm hay đụng tới:

- Khóa thống nhất ECDSA P-256 (`ecdsa-sha2-nistp256`); Secure Enclave không hỗ trợ Ed25519. Xem [keys.md](keys.md).
- `KeyID` của chứng chỉ luôn là `<preferred_username>@<device-id>`; log của `sshd` dựa vào định dạng này.
- Mọi thay đổi chính sách cấp quyền nằm trong `internal/policy` và phải có test.
- Proof-of-possession: thông điệp ký định nghĩa trong `internal/api/types.go` (`EnrollMessage`, `SignMessage`); đổi định dạng thì tăng hậu tố `-v1`. App Swift phải khớp `internal/api/testdata/pop_vectors.json`.
- Không đưa khóa CA vào repo; dev dùng `make dev-keys` (thư mục `deploy/dev-secrets/` bị ignore).
- Đổi hành vi thì sửa tài liệu gốc trước ([keys.md](keys.md), [access.md](access.md)), rồi mới cập nhật sơ đồ ở `flows/`.

## 4. Bản đồ tài liệu cho người phát triển

| Tài liệu | Nội dung |
| --- | --- |
| [dev-setup.md](dev-setup.md) | Dựng stack dev, điều kiện Keycloak, lệnh kiểm tra |
| [client-config.md](client-config.md) | Cách client lấy cấu hình từ CA (`/v1/client-config`) |
| [decisions.md](decisions.md) | Các quyết định kiến trúc đã chốt |
| [keys.md](keys.md) | Loại khóa, attestation, luật `prod` (tài liệu gốc) |
| [access.md](access.md) | Cấp quyền theo nhóm server, tag, `everyone` |
| [flows/](flows/README.md) | Sơ đồ luồng dữ liệu của toàn hệ thống |
| [plans/](plans/) | Kế hoạch: [nhiều CA](plans/multi-ca.md), [workload access cho CI/agent](plans/agent-clients.md), [song ngữ](plans/i18n.md) |
| [`../../i18n-glossary.md`](../../i18n-glossary.md) | Bảng thuật ngữ vi/en dùng cho mọi catalog dịch |
| [`deploy/README-node.md`](../../../deploy/README-node.md), [`deploy/README-prod.md`](../../../deploy/README-prod.md), [`deploy/README-tunnel.md`](../../../deploy/README-tunnel.md), [`deploy/vault/README.md`](../../../deploy/vault/README.md) | Vận hành node, production, tunnel, Vault |
