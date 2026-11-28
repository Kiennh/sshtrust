# SSH gateway + ghi phiên (giai đoạn 4 — yêu cầu cho prod, CHƯA CÀI ĐẶT)

**Trạng thái hiện tại:** thư mục này mới có tài liệu, chưa có dòng mã nào.
- Chưa có gateway, nên **chưa có ghi phiên** nào cho vùng prod.
- Chưa có cơ chế ép phiên prod đi qua gateway: policy hiện không gán `source-address`.
- Đây là **điều kiện chặn trước khi mở prod** nếu yêu cầu ghi phiên còn hiệu lực.
- Việc cần làm: (1) cài gateway fail-closed (từ chối khi không ghi được phiên); (2) luật policy gán `source-address` = IP gateway cho principal `prod-*`; (3) test cho cả hai.

Yêu cầu đã chốt: ghi lại phiên SSH vào vùng production.

Hướng đề xuất:
- Gateway đặt trước vùng prod; người dùng `ssh -J gateway.evg.internal prod-host`.
- Gateway xác thực người dùng bằng chính chứng chỉ SSHTrust, rồi mở phiên tới đích bằng chứng chỉ ngắn hạn do CA cấp cho gateway (principal theo người dùng).
- Ghi phiên dạng asciicast v2, lưu object storage, chỉ mục theo `KeyID` + serial.
- Ứng viên: tự viết bằng `golang.org/x/crypto/ssh` (proxy + tee PTY), hoặc đánh giá Teleport/Warpgate làm gateway riêng.
- Chính sách (chưa có): principal `prod-*` chỉ được chấp nhận qua gateway (`source-address` = IP gateway trong cert). Luật này phải nằm trong `internal/policy` và có test.
