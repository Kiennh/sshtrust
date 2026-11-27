/** Chỉ cho phép đường dẫn nội bộ, tránh open redirect sau khi đăng nhập. */
export function safeReturnPath(p: unknown): string {
  if (typeof p !== 'string' || !p.startsWith('/') || p.startsWith('//') || p.startsWith('/\\')) return '/';
  if (p.startsWith('/auth/')) return '/';
  return p;
}

/**
 * `state` của oidc-client-ts: đăng nhập thường giữ nguyên chuỗi đường dẫn; đăng nhập lại (thao tác nguy hiểm)
 * dùng đối tượng để sau callback biết cần hiện thông báo "đã xác thực lại". Chỉ chứa đường dẫn, không token/dữ liệu form.
 */
export type LoginState = string | { path: string; reauth: true };

export function encodeLoginState(path: unknown, reauth: boolean): LoginState {
  const safe = safeReturnPath(path);
  return reauth ? { path: safe, reauth: true } : safe;
}

export function decodeLoginState(state: unknown): { path: string; reauthenticated: boolean } {
  if (state && typeof state === 'object' && !Array.isArray(state)) {
    const o = state as { path?: unknown; reauth?: unknown };
    return { path: safeReturnPath(o.path), reauthenticated: o.reauth === true };
  }
  return { path: safeReturnPath(state), reauthenticated: false };
}
