import { ApiError, CODE_REAUTH_REQUIRED, errorMessage } from '../api/client';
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

/** reauth_required từ CA: token hợp lệ nhưng đăng nhập quá cũ cho thao tác nguy hiểm. */
export function isReauthRequired(e: unknown): e is ApiError {
  return e instanceof ApiError && e.status === 401 && e.code === CODE_REAUTH_REQUIRED;
}
