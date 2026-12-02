import type { NodeClientSecretResponse } from '../api/types';
import i18n from '../i18n';

// Xóa "rotated secret" (api/openapi.yaml 0.13.3): realm bật client policy secret-rotation giữ secret cũ làm rotated secret.
// Nếu CA không xóa được (lỗi khác 404/405) thì secret CŨ vẫn có thể dùng trong thời gian ân hạn; admin phải xử lý tay.
// Trường vắng (CA cũ, hoặc xóa thành công/404/405) => không cảnh báo gì.

/** true chỉ khi CA báo `rotated_secret_purge_failed: true`. */
export function rotatedSecretPurgeFailed(r: Pick<NodeClientSecretResponse, 'rotated_secret_purge_failed'>): boolean {
  return r.rotated_secret_purge_failed === true;
}

/**
 * Câu nêu trạng thái secret CŨ sau khi tạo secret mới (tiếng Việt).
 * Khi có cảnh báo purge thì KHÔNG được khẳng định "đã mất hiệu lực" (realm có thể còn cho dùng rotated secret),
 * nên trả câu trỏ tới cảnh báo ở trên thay vì câu khẳng định.
 */
export function describeOldSecretStatus(r: Pick<NodeClientSecretResponse, 'rotated_secret_purge_failed'>): string {
  if (rotatedSecretPurgeFailed(r)) {
    return i18n.t('rotatedSecret.oldStillValid');
  }
  return i18n.t('rotatedSecret.oldRevoked');
}

/**
 * Nội dung cảnh báo (tiếng Việt) khi không xóa được rotated secret; null khi không cần cảnh báo.
 * Hiển thị cạnh secret mới trong hộp kết quả, không tự ẩn.
 */
export function describeRotatedSecretPurgeFailed(r: Pick<NodeClientSecretResponse, 'node_client' | 'rotated_secret_purge_failed'>): string | null {
  if (!rotatedSecretPurgeFailed(r)) return null;
  return i18n.t('rotatedSecret.purgeFailed', { node: r.node_client });

}
