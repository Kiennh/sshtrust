import { ApiError } from '../api/client';
import { describeApiError } from './apiErrors';
import type { Features, InstallSession } from '../api/types';
import i18n from '../i18n';
import { sanitizeText } from './sanitize';

export type InstallFlow = 'loading' | 'session' | 'manual';

/** Chọn luồng cài: lệnh một dòng khi CA bật install_sessions, ngược lại hướng dẫn 4 bước thủ công. */
export function chooseInstallFlow(features: Features | null | undefined, loading: boolean): InstallFlow {
  if (loading) return 'loading';
  return features?.install_sessions === true ? 'session' : 'manual';
}

/**
 * Hạn dùng của lệnh (epoch ms). Ưu tiên `ttl_seconds` tính từ lúc nhận phản hồi để không phụ thuộc lệch
 * đồng hồ giữa trình duyệt và CA; thiếu ttl hợp lệ thì dùng `expires_at`; không đọc được thì coi như đã hết hạn.
 */
export function sessionDeadline(s: Pick<InstallSession, 'expires_at' | 'ttl_seconds'>, receivedAtMs: number): number {
  if (Number.isFinite(s.ttl_seconds) && s.ttl_seconds > 0) return receivedAtMs + s.ttl_seconds * 1000;
  const t = Date.parse(s.expires_at);
  return Number.isNaN(t) ? receivedAtMs : t;
}

/** Số giây còn lại (làm tròn lên, không âm). */
export function remainingSeconds(deadlineMs: number, nowMs: number): number {
  return Math.max(0, Math.ceil((deadlineMs - nowMs) / 1000));
}

/** `m:ss`, hoặc `h:mm:ss` khi từ 1 giờ trở lên. */
export function formatRemaining(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const ss = String(s % 60).padStart(2, '0');
  return h > 0 ? `${h}:${String(m).padStart(2, '0')}:${ss}` : `${m}:${ss}`;
}

export type SessionPhase = 'active' | 'expiring' | 'expired';

/** Ngưỡng báo "sắp hết hạn" cho trình đọc màn hình (giây). */
export const EXPIRING_THRESHOLD_SECONDS = 60;

export function sessionPhase(remaining: number): SessionPhase {
  if (remaining <= 0) return 'expired';
  return remaining <= EXPIRING_THRESHOLD_SECONDS ? 'expiring' : 'active';
}

/** Thông báo cho trình đọc màn hình; chỉ có nội dung khi sắp hết hạn/đã hết hạn (đồng hồ không ồn). */
export function phaseAnnouncement(phase: SessionPhase): string {
  if (phase === 'expiring') return i18n.t('installSession.expiring');
  if (phase === 'expired') return i18n.t('installSession.expired');
  return '';
}


/**
 * Thông điệp lỗi khi tạo phiên cài. 409 (CA chưa bật cài node, server không có node_client, client không do
 * SSHTrust tạo) hiển thị nguyên văn thông điệp tiếng Việt của CA; 502 là lỗi Keycloak.
 */
export function describeInstallSessionError(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 404) return i18n.t('installSession.notFound');
    if (e.status === 502) {
      // Lỗi chung "CA trả HTTP n" không có chi tiết riêng: so với thông điệp đã dịch cùng status.
      const generic = i18n.t('common.caError', { status: e.status });
      const detail = e.message === generic ? '' : sanitizeText(e.message);
      return detail ? i18n.t('installSession.keycloakDownWithDetail', { detail }) : i18n.t('installSession.keycloakDown');
    }
  }
  // 403 keycloak_forbidden/auth_time_missing: nêu rõ quyền Keycloak cần có (tạo phiên cài đọc secret hiện tại của client node).
  return describeApiError(e, 'clients');
}
