# Tài liệu SSHTrust (Tiếng Việt)

[English](../en/README.md) · [Trang chủ dự án](../../README.md)

Tài liệu chia theo đối tượng đọc. Tiếng Việt là bản gốc; bản tiếng Anh nằm ở [`docs/en`](../en/README.md) (xem phạm vi dịch ở đó).

## Người dùng (dùng client để SSH)

| Tài liệu | Nội dung |
| --- | --- |
| [user/getting-started.md](user/getting-started.md) | Đăng nhập, đăng ký thiết bị, xin chứng chỉ, kết nối lần đầu |
| [user/cli.md](user/cli.md) | Lệnh dùng hằng ngày, autocomplete, `ssh <server>.sshtrust` |
| [user/multi-ca.md](user/multi-ca.md) | Dùng nhiều CA (profile) trên một máy |
| [user/macos.md](user/macos.md) | macOS: Keychain, ssh-agent, Secure Enclave, app Apple |

## Quản trị viên (vận hành hệ thống, cấp quyền)

| Tài liệu | Nội dung |
| --- | --- |
| [admin/access-management.md](admin/access-management.md) | Server, account, grant, môi trường `dev/staging/prod`, duyệt thiết bị, tự tạo client Keycloak cho node, log truy cập |
| [admin/workload-access.md](admin/workload-access.md) | Workload (runner CI/CD, agent AI): đăng ký, duyệt mục quyền, profile lệnh, vận hành |
| [`web/admin/README.md`](../../web/admin/README.md) | Từng màn hình của admin portal |
| [`deploy/README-node.md`](../../deploy/README-node.md) | Cài và vận hành `sshtrust-node`, host certificate, Keycloak Admin API |
| [`deploy/README-prod.md`](../../deploy/README-prod.md) | Production: build, reverse proxy, firewall, nâng cấp, giám sát |
| [`deploy/README-tunnel.md`](../../deploy/README-tunnel.md) | Cloudflare Tunnel cho môi trường dev |
| [`deploy/vault/README.md`](../../deploy/vault/README.md) | Vault giữ khóa CA |

## Người phát triển

| Tài liệu | Nội dung |
| --- | --- |
| [dev/architecture.md](dev/architecture.md) | Thành phần, cấu trúc thư mục, quy ước |
| [dev/dev-setup.md](dev/dev-setup.md) | Dựng stack dev, điều kiện Keycloak, lệnh kiểm tra |
| [dev/client-config.md](dev/client-config.md) | Client lấy cấu hình từ CA (`/v1/client-config`) |
| [dev/decisions.md](dev/decisions.md) | Quyết định kiến trúc đã chốt |
| [dev/keys.md](dev/keys.md) | Loại khóa, attestation, luật `prod` (tài liệu gốc) |
| [dev/access.md](dev/access.md) | Cấp quyền theo nhóm server, tag, `everyone` |
| [dev/flows/](dev/flows/README.md) | Sơ đồ luồng dữ liệu (client, CA, node, portal) |
| [dev/plans/](dev/plans/) | Kế hoạch: [nhiều CA](dev/plans/multi-ca.md), [workload access cho CI/agent](dev/plans/agent-clients.md), [song ngữ vi/en](dev/plans/i18n.md) |
| [`apple/README.md`](../../apple/README.md), [`apple/ios/README.md`](../../apple/ios/README.md) | Swift package, app macOS, app iOS |
| [`gateway/README.md`](../../gateway/README.md) | SSH gateway ghi phiên (chưa cài đặt) |
| [`../i18n-glossary.md`](../i18n-glossary.md) | Bảng thuật ngữ vi/en |

## Quy ước viết tài liệu

- Tiếng Việt là bản gốc. Đổi hành vi thì sửa bản tiếng Việt trước, rồi cập nhật bản tiếng Anh cùng tên ở `docs/en`.
- Hai bản có cùng đường dẫn tương đối (`docs/vi/user/cli.md` ↔ `docs/en/user/cli.md`) và liên kết chéo ở dòng đầu mỗi tệp.
- Tài liệu gốc về khóa và attestation: [dev/keys.md](dev/keys.md); các README khác chỉ trỏ về đó, không lặp lại.
- README cạnh mã (`deploy/`, `apple/`, `web/admin/`, `gateway/`) viết cho người làm việc trong thư mục đó và hiện chỉ có tiếng Việt.
