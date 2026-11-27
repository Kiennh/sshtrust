// Chọn token cho từng request: token thường hay token NÂNG QUYỀN (chỉ ở bộ nhớ). Logic thuần để test được.

export interface TokenChoice {
  token: string | null;
  /** true khi request mang token nâng quyền (quyết định cách xử lý 401, xem api/client.ts). */
  elevated: boolean;
}

/**
 * Dùng token nâng quyền khi request cần (thao tác nguy hiểm, hoặc route đã từng bị 403 keycloak_forbidden với token
 * thường) VÀ có token đó còn dùng được; ngược lại dùng token thường (CA tự từ chối nếu thiếu).
 */
export function chooseToken(o: { wantElevated: boolean; elevated: string | null | undefined; normal: string | null }): TokenChoice {
  if (o.wantElevated && o.elevated) return { token: o.elevated, elevated: true };
  return { token: o.normal, elevated: false };
}

/** Khóa route (method + path bỏ query) để nhớ "route này cần token nâng quyền vì token thường thiếu quyền Keycloak". */
export function routeKey(method: string, path: string): string {
  return `${method.toUpperCase()} ${path.split('?')[0] ?? path}`;
}

/** CA chỉ chấp nhận token nâng quyền ở /v1/admin/*. */
export function isAdminPath(path: string): boolean {
  return path.startsWith('/v1/admin/');
}

/**
 * Token thường bị 403 keycloak_forbidden (admin thiếu view-users/manage-clients) trong khi đang có token nâng quyền
 * còn dùng được: thử lại ĐÚNG một lần bằng token nâng quyền (mang các quyền đó). Không áp dụng nếu request vốn đã
 * dùng token nâng quyền (thử lại cũng không khác).
 */
export function shouldRetryWithElevated(o: {
  status: number;
  code: string | undefined;
  usedElevated: boolean;
  path: string;
  hasElevated: boolean;
}): boolean {
  return o.status === 403 && o.code === 'keycloak_forbidden' && !o.usedElevated && o.hasElevated && isAdminPath(o.path);
}
