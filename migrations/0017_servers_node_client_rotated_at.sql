-- Mốc xoay secret của node client (security review R2-01).
--
-- node_client_rotated_at: thời điểm (đồng hồ CA) lần xoay secret gần nhất của
-- node_client (POST /v1/admin/servers/{id}/node-client/rotate-secret), ghi
-- trong cùng giao dịch với việc thu hồi host cert của client. NULL = chưa
-- từng xoay.
--
-- Access token cấp bằng secret cũ vẫn hợp lệ offline (JWKS) tới exp, nên CA
-- từ chối ở /v1/hosts/sign, /v1/node/principals và /v1/node/events token của
-- client này có iat <= mốc (hoặc không có iat). Mốc chỉ tăng; CA xóa nó khi
-- node_client đổi (mốc thuộc về một client, như node_client_sub).
--
-- Cột cho phép NULL, không ràng buộc: CA cũ chạy được trên schema mới nhưng
-- không biết mốc; áp migration này trước khi chạy CA mới.

ALTER TABLE servers ADD COLUMN IF NOT EXISTS node_client_rotated_at TIMESTAMPTZ;
