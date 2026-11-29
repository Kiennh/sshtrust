import type { NodeClientSecretResponse } from '../api/types';

// Xóa "rotated secret" (api/openapi.yaml 0.13.3): realm bật client policy secret-rotation giữ secret cũ làm rotated secret.
// Nếu CA không xóa được (lỗi khác 404/405) thì secret CŨ vẫn có thể dùng trong thời gian ân hạn; admin phải xử lý tay.
// Trường vắng (CA cũ, hoặc xóa thành công/404/405) => không cảnh báo gì.

/** true chỉ khi CA báo `rotated_secret_purge_failed: true`. */
export function rotatedSecretPurgeFailed(r: Pick<NodeClientSecretResponse, 'rotated_secret_purge_failed'>): boolean {
  return r.rotated_secret_purge_failed === true;
}

/**
 * Nội dung cảnh báo (tiếng Việt) khi không xóa được rotated secret; null khi không cần cảnh báo.
 * Hiển thị cạnh secret mới trong hộp kết quả, không tự ẩn.
 */
export function describeRotatedSecretPurgeFailed(r: Pick<NodeClientSecretResponse, 'node_client' | 'rotated_secret_purge_failed'>): string | null {
  if (!rotatedSecretPurgeFailed(r)) return null;
  return (
    `CA đã tạo secret mới nhưng KHÔNG xóa được rotated secret (secret cũ) của client ${r.node_client} trên Keycloak. ` +
    'Realm bật client policy secret-rotation nên secret CŨ có thể VẪN DÙNG ĐƯỢC trong thời gian ân hạn. ' +
    `Cách xử lý: vào Keycloak → Clients → ${r.node_client} → Credentials và xóa rotated secret bằng tay; ` +
    'hoặc bấm "Tạo lại secret" lần nữa để xoay lại secret.'
  );
}
