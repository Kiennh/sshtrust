# SSH gateway + ghi phiên (giai đoạn 4 — bắt buộc cho prod)

Yêu cầu đã chốt: ghi lại phiên SSH vào vùng production.

Hướng đề xuất:
- Gateway đặt trước vùng prod; người dùng `ssh -J gateway.evg.internal prod-host`.
- Gateway xác thực người dùng bằng chính chứng chỉ SSHTrust, rồi mở phiên tới đích bằng chứng chỉ ngắn hạn do CA cấp cho gateway (principal theo người dùng).
- Ghi phiên dạng asciicast v2, lưu object storage, chỉ mục theo `KeyID` + serial.
- Ứng viên: tự viết bằng `golang.org/x/crypto/ssh` (proxy + tee PTY), hoặc đánh giá Teleport/Warpgate làm gateway riêng.
- Chính sách: principal `prod-*` chỉ được chấp nhận qua gateway (`source-address` = IP gateway trong cert).
