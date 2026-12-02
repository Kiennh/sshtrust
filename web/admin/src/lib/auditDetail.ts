import i18n from '../i18n';
// Tóm tắt các trường chính của detail audit để hiển thị dễ đọc (JSON đầy đủ vẫn hiện bên dưới).

export interface DetailItem {
  title: string;
  value: string;
}

const yesNo = (v: unknown): string | null => (typeof v === 'boolean' ? (v ? i18n.t('auditDetail.yes') : i18n.t('auditDetail.no')) : null);
const num = (v: unknown): string | null => (typeof v === 'number' && Number.isFinite(v) ? String(v) : null);
const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const strList = (v: unknown): string | null =>
  Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string') ? (v as string[]).join(', ') : null;

/** Lý do từ chối host_allow.* (detail.reason) => tiếng Việt; lý do lạ giữ nguyên. */
/** Nhãn lý do từ chối host_allow (detail.reason); lý do lạ giữ nguyên. */
const DENY_REASON_KEYS: Record<string, string> = {
  'admin authorization failed': 'auditDetail.denyReasons.adminAuthorization',
  'invalid body': 'auditDetail.denyReasons.invalidBody',
  'invalid pattern': 'auditDetail.denyReasons.invalidPattern',
  'pattern in config': 'auditDetail.denyReasons.patternInConfig',
  'pattern exists': 'auditDetail.denyReasons.patternExists',
  'limit reached': 'auditDetail.denyReasons.limitReached',
  'invalid query': 'auditDetail.denyReasons.invalidQuery',
  'pattern not found': 'auditDetail.denyReasons.patternNotFound',
};

function denyReasonLabel(reason: string): string {
  const key = DENY_REASON_KEYS[reason];
  return key ? i18n.t(key as never) : reason;
}

/** Nguồn mẫu (admin/config) theo ngôn ngữ; giá trị lạ giữ nguyên. */
function sourceName(source: string): string {
  return source === 'admin' || source === 'config' ? i18n.t(`auditDetail.sources.${source}`) : source;
}


/**
 * - device.delete: thiết bị đã thu hồi từ trước chưa, số cert bị thu hồi lúc xoá, số grant bị xoá theo.
 * - host_allow.add/remove (0.8.0): mẫu, nguồn, số server khớp, mẫu rộng, server bị ảnh hưởng khi gỡ, lý do từ chối.
 * - node_client.rotate_secret: kết quả ghim danh tính node (`pinned` / `pin_error`; lỗi ghim không chặn việc xoay secret).
 */
export function auditDetailSummary(action: string, detail: Record<string, unknown> | null | undefined): DetailItem[] {
  if (!detail) return [];
  const items: DetailItem[] = [];
  const add = (title: string, value: string | null) => value !== null && items.push({ title, value });
  if (action === 'device.delete') {
    add(i18n.t('auditDetail.labels.previouslyRevoked'), yesNo(detail.previously_revoked));
    add(i18n.t('auditDetail.labels.revokedCerts'), num(detail.revoked_certs));
    add(i18n.t('auditDetail.labels.deletedGrants'), num(detail.deleted_grants));
  } else if (action === 'host_allow.add' || action === 'host_allow.remove') {
    add(i18n.t('auditDetail.labels.pattern'), str(detail.pattern));
    const source = str(detail.source);
    add(i18n.t('auditDetail.labels.source'), source === null ? null : sourceName(source));
    add(i18n.t('auditDetail.labels.matchingServers'), num(detail.matching_servers));
    add(i18n.t('auditDetail.labels.broad'), yesNo(detail.broad));
    add(i18n.t('auditDetail.labels.addedBy'), str(detail.created_by_username));
    add(i18n.t('auditDetail.labels.affectedServers'), num(detail.affected_servers));
    add(i18n.t('auditDetail.labels.affectedServerNames'), strList(detail.affected_server_names));
    const reason = str(detail.reason);
    add(i18n.t('auditDetail.labels.denyReason'), reason === null ? null : denyReasonLabel(reason));
  } else if (action === 'node_client.rotate_secret') {
    add(i18n.t('auditDetail.labels.pinned'), yesNo(detail.pinned));
    add(i18n.t('auditDetail.labels.pinError'), str(detail.pin_error));
  }
  return items;
}
