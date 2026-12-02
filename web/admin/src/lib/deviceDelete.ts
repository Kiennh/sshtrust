import { ApiError, CODE_SELF_DELETE } from '../api/client';
import type { Device } from '../api/types';

// Logic thuần cho "Xoá hẳn thiết bị" (api/openapi.yaml 0.6.0, docs/vi/dev/keys.md mục 3.2). Kiểm tra ở portal chỉ để báo sớm:
// CA mới là nơi quyết định (so `sub`, từ chối 403 self_delete).

/** Thiết bị của chính quản trị viên đang đăng nhập (so username). Trả lý do vô hiệu nút hoặc null. */
export function selfDeleteReason(d: Pick<Device, 'owner_username'>, currentUsername: string): string | null {
  const owner = d.owner_username?.trim().toLowerCase();
  const me = currentUsername.trim().toLowerCase();
  if (!owner || !me || owner !== me) return null;
  return 'Đây là thiết bị của chính bạn: quản trị viên không được tự xoá hẳn thiết bị của mình (tách nhiệm vụ). Dùng "Thu hồi" hoặc nhờ quản trị viên khác.';
}

/** Chuỗi người dùng phải gõ lại để xác nhận: tên thiết bị (đúng từng ký tự). */
export function deleteConfirmText(d: Pick<Device, 'name'>): string {
  return d.name;
}

export interface DeleteError {
  message: string | null;
  /** Danh sách đã cũ (thiết bị không còn): nơi gọi làm mới khi đóng hộp thoại. */
  stale: boolean;
}

/**
 * Thông điệp tiếng Việt cho lỗi xoá thiết bị. `message` null => dùng thông điệp chuẩn (lỗi chung).
 * 401 `reauth_required` do `useDangerous` xử lý trước khi tới đây.
 */
export function describeDeleteError(e: unknown): DeleteError {
  if (!(e instanceof ApiError)) return { message: null, stale: false };
  if (e.code === CODE_SELF_DELETE) {
    return {
      message: 'CA từ chối: bạn không được xoá hẳn thiết bị của chính mình (tách nhiệm vụ). Dùng "Thu hồi" hoặc nhờ quản trị viên khác. Chưa có gì bị thay đổi.',
      stale: false,
    };
  }
  if (e.status === 404) {
    return { message: 'Không tìm thấy thiết bị (có thể đã bị xoá trước đó). Danh sách sẽ được làm mới khi bạn đóng hộp thoại này.', stale: true };
  }
  return { message: null, stale: false };
}
