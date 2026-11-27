export interface AppConfig {
  caUrl: string;
  oidcIssuer: string;
  oidcClientId: string;
  /** Client OIDC nâng quyền (token ngắn hạn cho thao tác nguy hiểm); vắng => đăng nhập lại cùng client như cũ. */
  oidcElevatedClientId?: string;
  adminGroup: string;
}

type Env = Record<string, string | undefined>;

/** Đọc cấu hình từ biến Vite; ném lỗi tiếng Việt nếu thiếu/sai. Không có giá trị cứng. */
export function loadConfig(env: Env): AppConfig {
  const missing: string[] = [];
  const get = (k: string) => {
    const v = env[k]?.trim();
    if (!v) missing.push(k);
    return v ?? '';
  };
  const caUrl = get('VITE_CA_URL');
  const oidcIssuer = get('VITE_OIDC_ISSUER');
  const oidcClientId = get('VITE_OIDC_CLIENT_ID');
  if (missing.length) throw new Error(`Thiếu biến môi trường: ${missing.join(', ')} (xem .env.example).`);
  for (const [k, v] of [['VITE_CA_URL', caUrl], ['VITE_OIDC_ISSUER', oidcIssuer]] as const) {
    let u: URL;
    try {
      u = new URL(v);
    } catch {
      throw new Error(`${k} không phải URL hợp lệ.`);
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error(`${k} phải là http(s).`);
  }
  const elevated = env.VITE_OIDC_ELEVATED_CLIENT_ID?.trim() || undefined;
  if (elevated && elevated === oidcClientId) {
    throw new Error('VITE_OIDC_ELEVATED_CLIENT_ID phải khác VITE_OIDC_CLIENT_ID (hai client Keycloak riêng).');
  }
  return {
    caUrl: caUrl.replace(/\/+$/, ''),
    oidcIssuer,
    oidcClientId,
    ...(elevated ? { oidcElevatedClientId: elevated } : {}),
    adminGroup: env.VITE_ADMIN_GROUP?.trim() || '/sshtrust/admins',
  };
}
