import i18n from '../i18n';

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
  if (s < 60) return i18n.t('reauth.seconds', { n: s });
  return i18n.t('reauth.minutes', { n: Math.ceil(s / 60) });
}

export type ReauthPurpose = 'server-client' | 'server-delete' | 'install-session' | 'node-secret-rotate' | 'device-approve' | 'device-attest' | 'device-delete' | 'host-allow-add' | 'host-allow-remove' | 'grant' | 'group-members' | 'server-tags' | 'server-accounts' | 'workload-create' | 'workload-resume' | 'workload-access-create' | 'workload-approve' | 'exec-profile-version';

/** Khóa lý do (theo ngôn ngữ đang chọn) vì sao thao tác cần xác thực lại. */
const REASON_KEYS: Record<ReauthPurpose, string> = {
  'server-client': 'reauth.reasons.serverClient',
  'server-delete': 'reauth.reasons.serverDelete',
  'install-session': 'reauth.reasons.installSession',
  'node-secret-rotate': 'reauth.reasons.nodeSecretRotate',
  'device-approve': 'reauth.reasons.deviceApprove',
  'device-attest': 'reauth.reasons.deviceAttest',
  'device-delete': 'reauth.reasons.deviceDelete',
  'host-allow-add': 'reauth.reasons.hostAllowAdd',
  'host-allow-remove': 'reauth.reasons.hostAllowRemove',
  grant: 'reauth.reasons.grant',
  'group-members': 'reauth.reasons.groupMembers',
  'server-tags': 'reauth.reasons.serverTags',
  'server-accounts': 'reauth.reasons.serverAccounts',
  'workload-create': 'workloads.reauth.create',
  'workload-resume': 'workloads.reauth.resume',
  'workload-access-create': 'workloads.reauth.accessCreate',
  'workload-approve': 'workloads.reauth.approve',
  'exec-profile-version': 'execProfiles.reauth.version',
};

function reauthReason(purpose: ReauthPurpose): string {
  return i18n.t(REASON_KEYS[purpose] as never);
}

export function reauthMessage(purpose: ReauthPurpose | undefined, maxAgeSeconds: number | undefined): string {
  const within = maxAgeSeconds && maxAgeSeconds > 0 ? i18n.t('reauth.withinRecent', { duration: formatMaxAge(maxAgeSeconds) }) : i18n.t('reauth.withinGeneric');
  const why = purpose ? reauthReason(purpose) : i18n.t('reauth.defaultReason');
  return i18n.t('reauth.message', { why, within });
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
    const needed = i18n.t(access === 'directory' ? 'keycloak.needDirectory' : 'keycloak.needClients');
    return i18n.t('errors.keycloak_forbidden', { needed, detail });
  }
  if (code === 'portal_token_overprivileged') return i18n.t('errors.portal_token_overprivileged', { detail });
  if (code === 'auth_time_missing') return i18n.t('errors.auth_time_missing', { detail });
  return null;
}
