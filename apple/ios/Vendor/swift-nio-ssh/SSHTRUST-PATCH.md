# Bản vá SSHTrust cho swift-nio-ssh

Mã nguồn ở đây là `apple/swift-nio-ssh` tag `0.15.2` (commit `e8de09a26d3d0a6ecf509fe0554bd27a6f9ee3d0`, Apache-2.0,
xem `LICENSE.txt`), chỉ giữ target `NIOSSH`.

## Vì sao phải vendor

Client của NIOSSH chỉ quảng bá các thuật toán host key trần (`ssh-ed25519`, `ecdsa-sha2-nistp256`, ...), không quảng bá
`*-cert-v01@openssh.com`. Máy chủ OpenSSH có `HostCertificate` khi đó gửi khóa trần, nên client không bao giờ thấy được
chứng chỉ host. SSHTrust chỉ tin máy chủ qua chứng chỉ host do host CA ký, vì vậy cần client thương lượng được thuật toán
chứng chỉ. Thư viện đã sẵn sàng đọc/kiểm khóa có chứng chỉ (`NIOSSHCertifiedPublicKey`, kiểm chữ ký trao đổi khóa qua khóa
bên trong chứng chỉ), chỉ thiếu danh sách thuật toán phía client.

## Thay đổi

Bản vá gồm hai file, đánh dấu bằng chữ `SSHTRUST PATCH`:

- `Sources/NIOSSH/SSHClientConfiguration.swift`: thêm thuộc tính `serverHostKeyAlgorithms` (mặc định `certificateOnlyHostKeyAlgorithms`), hai hằng `certificateOnlyHostKeyAlgorithms` (`ecdsa-sha2-nistp256-cert-v01@openssh.com`) và `bareHostKeyAlgorithms` (bốn thuật toán trần của upstream).
- `Sources/NIOSSH/Key Exchange/SSHKeyExchangeStateMachine.swift`: `supportedHostKeyAlgorithms`, nhánh `.client`, danh sách host key algorithm của role client từ bốn thuật toán trần thành đúng một: `ecdsa-sha2-nistp256-cert-v01@openssh.com`
(nay đọc từ `SSHClientConfiguration`, xem dưới). Máy chủ không có chứng
chỉ host P-256 thì thương lượng khóa thất bại (fail-closed), không có đường lui về khóa trần. Việc kiểm tra chứng chỉ (CA,
chữ ký, hạn, loại host, principal) nằm ở `SSHTrustTerminal` (`HostKeyVerifier`), không ở thư viện.

Danh sách này nay là cấu hình client: `SSHClientConfiguration.serverHostKeyAlgorithms` (`SSHClientConfiguration.swift`), MẶC ĐỊNH vẫn chỉ
chứng chỉ P-256 (fail-closed như trên). Chỉ phiên tới **máy chủ ngoài** (người dùng tự thêm, không có host CA) đặt
`SSHClientConfiguration.bareHostKeyAlgorithms` (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`); khi đó `SSHTrustTerminal` không tin khóa trần mà chỉ chấp nhận
đúng dấu vân tay đã ghim (`ExternalHostKeyVerifier`). Máy chủ của SSHTrust không bao giờ dùng danh sách khóa trần.

## Khi nâng cấp

Lấy bản upstream mới, chép lại `Sources/NIOSSH`, rồi áp lại hai chỗ trên (tìm chữ `SSHTRUST PATCH`):
`SSHClientConfiguration.swift` (thuộc tính `serverHostKeyAlgorithms` và hai hằng) và nhánh `.client` của `supportedHostKeyAlgorithms`
trong `SSHKeyExchangeStateMachine.swift`. Hằng `supportedServerHostKeyAlgorithms` cùng file (khoảng dòng 613) hiện KHÔNG còn được
dùng ở đâu (chỉ còn là khai báo): không cần áp lại, có thể xóa. Sau đó chạy `swift test` trong
`apple/ios/SSHTrustTerminal` (có test tích hợp với sshd thật). Nên đề xuất upstream thêm cấu hình danh sách host key
algorithm cho client để bỏ bản vá này.
