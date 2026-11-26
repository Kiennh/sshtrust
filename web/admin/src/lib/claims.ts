// Đọc claim từ access token CHỈ để ẩn/hiện giao diện. Không xác minh chữ ký:
// chốt chặn thật là CA (kiểm tra nhóm admin cho mọi /v1/admin/*).

export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const obj: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? (obj as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function groupsFromAccessToken(token: string): string[] {
  const claims = decodeJwtPayload(token);
  const g = claims?.groups;
  return Array.isArray(g) ? g.filter((x): x is string => typeof x === 'string') : [];
}

/** So khớp chính xác như CA (không chuẩn hóa dấu '/'). */
export function isAdminGroup(groups: readonly string[], adminGroup: string): boolean {
  return adminGroup !== '' && groups.includes(adminGroup);
}
