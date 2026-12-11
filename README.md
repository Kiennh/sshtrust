# SSHTrust

Tiếng Việt · [English](README.en.md)

Đăng nhập SSH bằng **chứng chỉ OpenSSH ngắn hạn**, gắn với **người dùng công ty (Keycloak)** và **thiết bị đã đăng ký, đã được duyệt**. Không chép khóa công khai lên từng server, không còn khóa SSH sống mãi; server chỉ cần OpenSSH.

## Tính năng

**Xác thực**
- Chứng chỉ SSH ngắn hạn do CA ký sau khi đăng nhập SSO (Keycloak); hết hạn là hết quyền.
- Mỗi chứng chỉ gắn với một thiết bị đã đăng ký và được quản trị viên duyệt; `KeyID` luôn là `<người dùng>@<thiết bị>` nên log `sshd` truy được ai, máy nào.
- Khóa thiết bị ECDSA P-256 có thể nằm trong phần cứng (Secure Enclave trên Mac/iPhone), không xuất được.
- Xác minh cả chiều ngược lại: server trình **host certificate**, client không còn phải bấm "yes" cho host lạ.
- Khóa CA giữ trong HashiCorp Vault; CA không bao giờ chạm vào khóa riêng của người dùng.

**Phân quyền**
- Cấp quyền theo server và account cho người dùng, nhóm, role Keycloak hoặc riêng một thiết bị; có hạn và lý do.
- Gom server theo nhóm hoặc tag; cấp một lần cho cả nhóm.
- Môi trường `dev` / `staging` / `prod`: `prod` luôn đòi MFA, chứng chỉ rất ngắn và khóa phần cứng; `root` luôn được coi là nhạy cảm.
- Thu hồi tức thì: xóa quyền, đổi môi trường hay thu hồi thiết bị đều đưa chứng chỉ còn hạn vào danh sách thu hồi (KRL) mà `sshd` đọc.

**Vận hành**
- Admin portal: server, quyền, người dùng, thiết bị, chứng chỉ, log truy cập.
- Audit đầy đủ, gồm cả **lần đăng nhập SSH thật** gửi về từ server (đối chiếu với chứng chỉ đã cấp).
- `sshtrust-node` trên server tự đồng bộ User CA, KRL, principals và host certificate; cài bằng một lệnh.
- CA stateless, chạy nhiều bản sau load balancer; PostgreSQL làm kho dữ liệu.

**Trải nghiệm người dùng**
- CLI `sshtrust` cho Windows, macOS, Linux: `connect` chọn server bằng bộ lọc, autocomplete cho bash/zsh/fish/PowerShell, hoặc dùng `ssh` thuần qua `ssh_config`.
- App macOS (menu bar) và app iOS có terminal nhúng.
- Một máy dùng được nhiều CA (dev, prod...) với khóa và đăng nhập tách biệt.
- Giao diện admin portal và client đang được bổ sung tiếng Anh (xem Roadmap).

## Nền tảng client

| Nền tảng | Trạng thái |
| --- | --- |
| Windows, macOS, Linux (CLI) | Dùng được; khóa phần mềm, macOS có Secure Enclave qua binary phụ |
| macOS (app menu bar) | Dùng được, khóa Secure Enclave hoặc phần mềm; chưa notarize |
| iOS | Dùng được, có terminal nhúng; Secure Enclave chưa kiểm chứng trên iPhone thật |
| Android | Mới có thiết kế, chưa có mã |

## Roadmap

Việc mở `prod` phụ thuộc hai hạng mục đánh dấu **[chặn prod]**: hiện chưa ai xin được chứng chỉ vào server `prod` (khóa phần cứng chưa được CA xác minh) và chưa có ghi phiên.

**Đang làm**
- Client áp KRL của Host CA để thu hồi host certificate (CA đã phát hành, CLI và app chưa dùng).
- Hỗ trợ song ngữ Việt/Anh cho admin portal, CLI và các app Apple.
- Chạy thử Secure Enclave trên iPhone và hộp Touch ID thật.

**Tiếp theo**
- **[chặn prod]** Xác minh attestation phần cứng: TPM 2.0 (Windows/Linux) kèm keystore TPM ở client; App Attest cho iOS (cần Apple Developer trả phí).
- **[chặn prod]** SSH gateway ghi lại phiên (asciicast, fail-closed) và luật ép phiên prod đi qua gateway.

**Kế hoạch**
- App Android (Keystore/StrongBox, Key Attestation).
- Workload access: runner CI/CD và agent AI đăng ký một lần, admin duyệt trên portal; sau đó xin chứng chỉ SSH vài phút bằng token OIDC của nền tảng, chỉ chạy được profile lệnh đã duyệt (`force-command`, `source-address`), không giữ bí mật dài hạn.
- App macOS: màn quản trị, notarize; chế độ tương thích Termius/JuiceSSH trên macOS.
- Khóa bảo mật FIDO2.

Chi tiết từng kế hoạch: [docs/vi/dev/plans](docs/vi/dev/plans/).

## Tài liệu

Tài liệu chia theo người đọc, có tiếng Việt và tiếng Anh: **[mục lục tài liệu](docs/README.md)**.

| Bạn là | Bắt đầu từ |
| --- | --- |
| Người dùng | [Bắt đầu nhanh](docs/vi/user/getting-started.md) · [Lệnh hằng ngày](docs/vi/user/cli.md) |
| Quản trị viên | [Quản lý server và quyền](docs/vi/admin/access-management.md) · [Cài node](deploy/README-node.md) · [Production](deploy/README-prod.md) |
| Người phát triển | [Kiến trúc](docs/vi/dev/architecture.md) · [Dựng môi trường dev](docs/vi/dev/dev-setup.md) · [Quyết định đã chốt](docs/vi/dev/decisions.md) |

Phương án kỹ thuật tổng thể: [SSHTrust – Phương án kỹ thuật](https://claude.ai/artifact/6XQeXz6wVwrmf8A5A4gxWV).
