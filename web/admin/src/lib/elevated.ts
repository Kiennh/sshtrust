// Token nâng quyền (client Keycloak riêng, ngắn hạn): chỉ nằm trong bộ nhớ, dùng lại tới khi sắp hết hạn rồi bỏ.
import { authTimeFromAccessToken } from './claims';
import { isLoginStale } from './reauth';

/** Còn ít hơn số giây này tới lúc hết hạn thì coi như hết (tránh gửi token chết giữa chừng). */
export const MIN_REMAINING_SECONDS = 20;

export interface ElevatedToken {
  accessToken: string;
  /** exp của token (giây epoch); thiếu => không dùng lại được. */
  expiresAt: number | undefined;
  /** auth_time (giây epoch); thiếu => chỉ dùng được khi CA không khai reauth_max_age_seconds. */
  authTime: number | undefined;
  /** sub của người đăng nhập, để so với phiên thường. */
  sub: string | undefined;
}

/** Token còn dùng được? exp còn đủ lâu và (nếu có hạn đăng nhập) auth_time vẫn mới. */
export function isElevatedUsable(
  t: ElevatedToken | null,
  nowMs: number,
  maxAgeSeconds?: number,
  minRemaining: number = MIN_REMAINING_SECONDS,
): boolean {
  if (!t || !t.accessToken) return false;
  if (typeof t.expiresAt !== 'number' || t.expiresAt - nowMs / 1000 <= minRemaining) return false;
  return !isLoginStale(maxAgeSeconds, t.authTime, nowMs);
}

/** Giữ token nâng quyền trong bộ nhớ (một biến). KHÔNG bao giờ ghi ra storage/URL/log. */
export class ElevatedTokenHolder {
  private token: ElevatedToken | null = null;

  set(t: ElevatedToken): void {
    this.token = t;
  }

  clear(): void {
    this.token = null;
  }

  /** Access token nếu còn dùng được; ngược lại bỏ token và trả null. */
  get(nowMs: number, maxAgeSeconds?: number): string | null {
    if (isElevatedUsable(this.token, nowMs, maxAgeSeconds)) return this.token!.accessToken;
    this.token = null;
    return null;
  }

  sub(): string | undefined {
    return this.token?.sub;
  }
}

/** Dựng ElevatedToken từ kết quả đăng nhập của thư viện OIDC. */
export function toElevatedToken(u: { access_token: string; expires_at?: number; profile?: { sub?: string } }): ElevatedToken {
  return {
    accessToken: u.access_token,
    expiresAt: u.expires_at,
    authTime: authTimeFromAccessToken(u.access_token),
    sub: u.profile?.sub,
  };
}

/**
 * Token nâng quyền có thuộc đúng người đang dùng portal không? Cần CẢ HAI sub (chuỗi không rỗng) và bằng nhau:
 * thiếu phiên thường, thiếu sub hay khác sub đều là không (fail-closed).
 */
export function sameSubject(mainSub: unknown, elevatedSub: unknown): boolean {
  return typeof mainSub === 'string' && mainSub !== '' && typeof elevatedSub === 'string' && elevatedSub !== '' && mainSub === elevatedSub;
}

export type ElevateOutcome = 'ok' | 'cancelled' | 'blocked' | 'mismatch' | 'unavailable' | { failed: string };

/** Phân loại lỗi của signinPopup thành kết quả cho UI. */
export function classifyPopupError(e: unknown): ElevateOutcome {
  const msg = e instanceof Error ? e.message : String(e ?? '');
  if (/blocked|disposed|failed to open/i.test(msg)) return 'blocked';
  if (/closed|abort/i.test(msg)) return 'cancelled';
  return { failed: msg };
}

/**
 * Thông điệp tiếng Việt cho kết quả không thành công; null khi ok.
 * `retryLabel`: nhãn nút người dùng bấm lại (mỗi nơi gọi có nút riêng, vd. "Đăng nhập lại", "Đăng nhập lấy quyền").
 */
export function describeElevateOutcome(o: ElevateOutcome, retryLabel = 'Đăng nhập lại'): string | null {
  if (o === 'ok') return null;
  if (o === 'cancelled') return `Cửa sổ đăng nhập đã bị đóng. Bấm "${retryLabel}" để thử lại.`;
  if (o === 'blocked') {
    return `Trình duyệt đã chặn cửa sổ đăng nhập (pop-up). Hãy cho phép cửa sổ bật lên cho trang này rồi bấm "${retryLabel}" lần nữa.`;
  }
  if (o === 'mismatch') {
    return 'Không xác minh được token nâng quyền thuộc đúng tài khoản đang dùng portal (khác tài khoản hoặc thiếu thông tin định danh). Hãy đăng nhập đúng tài khoản của mình.';
  }
  if (o === 'unavailable') return 'Portal chưa cấu hình client nâng quyền (VITE_OIDC_ELEVATED_CLIENT_ID).';
  return `Đăng nhập lại thất bại${o.failed ? `: ${o.failed}` : ''}.`;
}

/** CA báo token không hợp lệ (401 từ authn): với token nâng quyền thường là thiếu audience sshtrust-ca. */
const INVALID_TOKEN = /token\s+không\s+hợp\s+lệ/i;

/**
 * Thông điệp khi CA trả 401 thường cho request đã gửi TOKEN NÂNG QUYỀN. Khác với token thường, không đăng nhập lại ngầm
 * (đăng nhập lại cùng client sẽ lặp lại đúng lỗi này): nêu rõ lỗi từ CA và gợi ý cấu hình Keycloak.
 * `detail` là `error` của CA (có thể rỗng).
 */
export function describeElevatedRejection(detail: string): string {
  const d = detail.trim();
  const hint = INVALID_TOKEN.test(d)
    ? ' Nguyên nhân thường gặp: client nâng quyền thiếu mapper audience sshtrust-ca trên Keycloak (token không có aud=sshtrust-ca); ' +
      'báo quản trị Keycloak thêm mapper Audience cho client nâng quyền (VITE_OIDC_ELEVATED_CLIENT_ID).'
    : ' Báo quản trị hệ thống kiểm tra cấu hình client nâng quyền trên Keycloak.';
  return (
    `CA từ chối token nâng quyền${d ? ` (${d})` : ''}.${hint} ` +
    'Phiên đăng nhập thường của bạn vẫn giữ nguyên; token nâng quyền vừa dùng đã bị bỏ.'
  );
}
