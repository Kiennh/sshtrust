// Logic thuần cho "thao tác nguy hiểm cần đăng nhập gần đây". Kiểm tra phía portal chỉ phục vụ UX
// (báo trước, tránh gửi request chắc chắn bị từ chối); CA mới là nơi quyết định.

/** Đệm (giây) để báo sớm một chút trước khi hết hạn thật, bù độ trễ mạng và lệch đồng hồ nhỏ. */
export const REAUTH_SKEW_SECONDS = 5;

/**
 * Đăng nhập đã quá cũ cho thao tác nguy hiểm?
 * - maxAgeSeconds vắng/<= 0 (CA không khai hoặc features chưa tải): không kiểm tra => false.
 * - authTimeSeconds thiếu: coi như quá hạn => true (hộp thoại đăng nhập lại; CA vẫn trả lỗi rõ nếu token thiếu claim).
 */
export function isLoginStale(
  maxAgeSeconds: number | undefined,
  authTimeSeconds: number | undefined,
  nowMs: number,
  skewSeconds: number = REAUTH_SKEW_SECONDS,
): boolean {
  if (typeof maxAgeSeconds !== 'number' || !Number.isFinite(maxAgeSeconds) || maxAgeSeconds <= 0) return false;
  if (authTimeSeconds === undefined) return true;
  return nowMs / 1000 - authTimeSeconds >= maxAgeSeconds - skewSeconds;
}

/**
 * Kiểm tra trước khi gửi thao tác nguy hiểm: đọc auth_time hiện tại rồi so với hạn CA khai trong features.
 * true => phải đăng nhập lại trước (hiện hộp thoại, chưa gửi request).
 */
export async function needsReauthNow(
  maxAgeSeconds: number | undefined,
  getAuthTime: () => Promise<number | undefined>,
  nowMs: number,
): Promise<boolean> {
  // Không có hạn từ CA thì khỏi đọc token; lỗi đọc token => để CA quyết định (không chặn ở portal).
  if (typeof maxAgeSeconds !== 'number' || !(maxAgeSeconds > 0)) return false;
  try {
    return isLoginStale(maxAgeSeconds, await getAuthTime(), nowMs);
  } catch {
    return false;
  }
}

/** "5 phút" / "90 giây": thời hạn hiển thị cho người dùng (làm tròn lên phút khi từ 60 giây). */
export function formatMaxAge(seconds: number): string {
  const s = Math.max(1, Math.round(seconds));
  if (s < 60) return `${s} giây`;
  return `${Math.ceil(s / 60)} phút`;
}

export type ReauthPurpose = 'server-client' | 'server-delete' | 'install-session' | 'node-secret-rotate' | 'device-approve' | 'device-attest' | 'device-delete' | 'host-allow-add' | 'host-allow-remove' | 'grant' | 'group-members' | 'server-tags' | 'server-accounts';

/** Lý do tiếng Việt vì sao thao tác cần xác thực lại. */
const REASONS: Record<ReauthPurpose, string> = {
  'server-client': 'Thao tác này tạo hoặc đổi client Keycloak của node, gắn client có sẵn hoặc đổi hostname khi host_allow bật (node xin được host certificate cho hostname của server), hoặc đổi môi trường (env) của server (ảnh hưởng quyền gọi CA và chính sách cấp quyền)',
  'server-delete': 'Xóa server thu hồi cert người dùng và host certificate của server (KRL của Host CA), xóa quyền và có thể xóa client Keycloak của node',
  'install-session': 'Lệnh cài chứa thông tin xác thực của node và chạy bằng quyền root trên server',
  'node-secret-rotate': 'Tạo lại secret làm secret cũ của node mất hiệu lực ngay, hủy các lệnh cài chưa dùng và thu hồi host certificate mà client đó đã xin',
  'device-approve': 'Duyệt thiết bị cho phép thiết bị đó xin chứng chỉ SSH theo quyền của chủ sở hữu',
  'device-attest': 'Xác nhận phần cứng thủ công khiến CA coi thiết bị là khóa phần cứng (có thể được cấp principal prod nếu có quyền)',
  'device-delete': 'Xoá hẳn thiết bị thu hồi mọi chứng chỉ còn hạn, xoá quyền của thiết bị và loại vĩnh viễn khóa của thiết bị',
  'host-allow-add': 'Thêm mẫu hostname mở rộng phạm vi hostname mà node của server được cấp host certificate',
  'host-allow-remove': 'Gỡ mẫu hostname chặn node của các server khớp mẫu xin host certificate mới',
  grant: 'Cấp quyền thay đổi ai được đăng nhập SSH vào server',
  'group-members': 'Thêm server vào nhóm cấp ngay cho server đó mọi quyền (grant) đang nhắm nhóm',
  'server-accounts': 'Thêm account vào server cấp ngay quyền theo mọi grant nhóm server/tag đang phủ server này',
  'server-tags': 'Thêm tag cấp ngay cho server mọi quyền (grant) đang nhắm tag đó',
};

export function reauthMessage(purpose: ReauthPurpose | undefined, maxAgeSeconds: number | undefined): string {
  const within = maxAgeSeconds && maxAgeSeconds > 0 ? `${formatMaxAge(maxAgeSeconds)} gần nhất` : 'thời gian gần đây';
  const why = purpose ? REASONS[purpose] : 'Thao tác này thay đổi quyền truy cập hoặc client Keycloak';
  return `${why}, nên cần xác thực lại bằng thông tin đăng nhập trong ${within}.`;
}

export type KeycloakAccess = 'clients' | 'directory';

/**
 * Thông điệp rõ ràng cho 403 `keycloak_forbidden` / `auth_time_missing` (lỗi cấu hình/quyền, KHÔNG phải hết phiên).
 * `detail` là `error` của CA. Trả null nếu không phải hai mã này.
 */
export function describeKeycloakAccessError(
  code: string | undefined,
  detail: string,
  access: KeycloakAccess,
): string | null {
  if (code === 'keycloak_forbidden') {
    const need =
      access === 'directory'
        ? 'vai trò view-users của client realm-management'
        : 'vai trò manage-clients của client realm-management';
    return (
      `Tài khoản quản trị của bạn chưa đủ quyền trên Keycloak: cần ${need} (CA gọi Keycloak bằng chính token của bạn). ` +
      `Nhờ quản trị Keycloak cấp quyền rồi đăng nhập lại. Chi tiết từ CA: ${detail}`
    );
  }
  if (code === 'portal_token_overprivileged') {
    return (
      'Cấu hình Keycloak chưa an toàn: token của client portal thường (VITE_OIDC_CLIENT_ID) đang mang quyền realm-management ' +
      '(manage-clients) nên CA từ chối mọi thao tác quản trị. Đăng nhập lại không giúp được; báo quản trị Keycloak gỡ quyền này ' +
      `khỏi client/nhóm của portal và chỉ gán cho client nâng quyền. Chi tiết từ CA: ${detail}`
    );
  }
  if (code === 'auth_time_missing') {
    return (
      'Access token thiếu claim auth_time nên CA không xác định được thời điểm đăng nhập. Đây là lỗi cấu hình ' +
      `client Keycloak của portal (cần đưa auth_time vào access token); báo quản trị hệ thống. Chi tiết từ CA: ${detail}`
    );
  }
  return null;
}
