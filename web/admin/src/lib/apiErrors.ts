import { ApiError, CODE_DEVICE_NOT_FOUND, CODE_DEVICE_REVOKED, CODE_KEYCLOAK_FORBIDDEN, CODE_REAUTH_REQUIRED, errorMessage } from '../api/client';
import type { SubjectType } from '../api/types';
import { describeKeycloakAccessError, type KeycloakAccess } from './reauth';

/**
 * Thông điệp lỗi cho màn có gọi Keycloak qua CA: 403 keycloak_forbidden/auth_time_missing nói rõ quyền cần có;
 * lỗi khác dùng thông điệp chuẩn. `access` cho biết thao tác cần quyền Keycloak nào.
 */
export function describeApiError(e: unknown, access: KeycloakAccess): string {
  if (e instanceof ApiError && e.status === 403) {
    const m = describeKeycloakAccessError(e.code, e.message, access);
    if (m) return m;
  }
  return errorMessage(e);
}

/**
 * Lỗi khi tạo grant: device_not_found (400), device_revoked (409) và 409 trùng của chủ thể thiết bị được diễn giải
 * rõ; còn lại như `describeApiError(e, 'directory')` (tạo grant user có thể gọi Keycloak).
 */
export function describeGrantError(e: unknown, subjectType: SubjectType): string {
  if (e instanceof ApiError) {
    if (e.code === CODE_DEVICE_NOT_FOUND) {
      return 'Không tìm thấy thiết bị với ID này (sai ID hoặc thiết bị không còn). Chọn lại từ danh sách thiết bị.';
    }
    if (e.code === CODE_DEVICE_REVOKED) {
      return 'Thiết bị này đã bị thu hồi nên không thể cấp quyền. Hãy chọn thiết bị khác.';
    }
    if (subjectType === 'device' && e.status === 409 && !e.code) {
      return 'Thiết bị này đã có quyền vào account đó của server (trùng server, account và thiết bị).';
    }
  }
  return describeApiError(e, 'directory');
}

/** reauth_required từ CA: token hợp lệ nhưng đăng nhập quá cũ cho thao tác nguy hiểm. */
export function isReauthRequired(e: unknown): e is ApiError {
  return e instanceof ApiError && e.status === 401 && e.code === CODE_REAUTH_REQUIRED;
}

/**
 * Lỗi này sửa được bằng cách đăng nhập lấy quyền (client nâng quyền)? Chỉ 403 `keycloak_forbidden` của request đã gửi
 * token THƯỜNG: token nâng quyền mang view-users + manage-clients. Nếu request vốn đã dùng token nâng quyền thì
 * đăng nhập lại không đổi được gì nên không đề nghị.
 */
export function canElevateToFix(e: unknown): boolean {
  return e instanceof ApiError && e.status === 403 && e.code === CODE_KEYCLOAK_FORBIDDEN && !e.usedElevatedToken;
}

/** Lỗi đã đổi sang tiếng Việt kèm cờ "có nút Đăng nhập lấy quyền". */
export interface ShownError {
  message: string;
  canElevate: boolean;
}

export function toShownError(e: unknown, message: string): ShownError {
  return { message, canElevate: canElevateToFix(e) };
}
