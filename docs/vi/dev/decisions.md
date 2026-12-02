# Quyết định đã chốt

Ngôn ngữ: Tiếng Việt · [English](../../en/dev/decisions.md)

- **Keycloak:** dùng **realm công ty**, thêm client `sshtrust-client` (public, PKCE, Device Grant) và `sshtrust-ca`.
- **Host certificate** (`POST /v1/hosts/sign`): **mỗi `sshtrust-node` một client Keycloak riêng** (confidential, chỉ bật Service accounts; tắt Standard flow và Direct access grants). Mỗi mục `policy.hosts` chỉ liệt kê hostname **chính xác** của node đó và ghim `subject` = sub của service account. Proof-of-possession không chứng minh quyền sở hữu hostname, nên glob dùng chung nghĩa là một node bị chiếm thì cả vùng bị chiếm; CA vẫn cho phép wildcard (dev) nhưng ghi log WARN lúc khởi động. Mẫu: `configs/ca.prod.example.yaml`.
- **KRL** (`GET /v1/krl`): `krl_version` trong header tăng đơn điệu (unix giây lúc sinh); node từ chối KRL có version nhỏ hơn bản đang cài.
- **Thu hồi chứng chỉ host** (API 0.13.0): cert host còn hạn bị đánh dấu thu hồi (cờ `host_certs.revoked`) khi xóa server, đổi `hostname`, đổi hoặc bỏ `node_client`, hoặc xoay secret của client node. CA phát KRL của Host CA tại `GET /v1/krl/host` (công khai, cache 5 giây, có giới hạn tần suất theo IP). **Phía client chưa dùng KRL này** (CLI và app chưa tải và áp `RevokedHostKeys`): đang làm, chưa xong. Cho tới khi xong, thu hồi host cert chỉ có hiệu lực với bên nào tự dùng KRL host. Chi tiết và hợp đồng cho client: [keys.md](keys.md) mục 9.
- **Khóa CA:** giữ trong **HashiCorp Vault** (SSH secrets engine), CA chỉ quyết định ký gì.
- **Khóa thiết bị:** ECDSA P-256 duy nhất; `prod` chỉ nhận khóa phần cứng đã attested; CA không tin `key_protection` tự khai. Chi tiết và trạng thái cài đặt: [keys.md](keys.md).
- **Chưa có MDM** → thiết bị mới ở trạng thái `pending`, **admin duyệt**.
- **Ghi lại phiên cho prod là yêu cầu, nhưng hiện chưa có:** SSH gateway (giai đoạn 4) chưa được cài đặt (`gateway/` mới có README, chưa có mã). Vùng prod hiện CHƯA có ghi phiên và chưa có cơ chế ép phiên prod đi qua gateway (policy chưa gán `source-address`). Đây là điều kiện chặn trước khi mở prod nếu yêu cầu ghi phiên còn hiệu lực. Việc cần làm: cài gateway fail-closed và luật policy gán `source-address` = IP gateway cho principal prod, kèm test. Xem [`gateway/README.md`](../../../gateway/README.md).
- **Mobile:** app riêng là chính; chế độ tương thích Termius/JuiceSSH (khóa phần mềm, quyền hạn chế) là tùy chọn.
- **Audit log:** thời gian lưu cấu hình được (`audit.retention_days`).
- **Mở rộng:** CA stateless, chạy nhiều bản sau load balancer.
