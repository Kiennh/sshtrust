// Tóm tắt các trường chính của detail audit để hiển thị dễ đọc (JSON đầy đủ vẫn hiện bên dưới).

export interface DetailItem {
  title: string;
  value: string;
}

const yesNo = (v: unknown): string | null => (typeof v === 'boolean' ? (v ? 'Có' : 'Không') : null);
const num = (v: unknown): string | null => (typeof v === 'number' && Number.isFinite(v) ? String(v) : null);
const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const strList = (v: unknown): string | null =>
  Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string') ? (v as string[]).join(', ') : null;

/** Lý do từ chối host_allow.* (detail.reason) => tiếng Việt; lý do lạ giữ nguyên. */
export const HOST_ALLOW_DENY_REASONS: Record<string, string> = {
  'admin authorization failed': 'Không đủ quyền quản trị',
  'invalid body': 'Thân yêu cầu không hợp lệ',
  'invalid pattern': 'Mẫu không hợp lệ hoặc quá rộng',
  'pattern in config': 'Mẫu thuộc cấu hình CA (cố định)',
  'pattern exists': 'Mẫu đã có',
  'limit reached': 'Đã đủ số mẫu admin tối đa',
  'invalid query': 'Tham số pattern không hợp lệ',
  'pattern not found': 'Không có mẫu này',
};

const SOURCE_NAMES: Record<string, string> = { admin: 'admin', config: 'cấu hình CA' };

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
    add('Đã thu hồi trước khi xoá', yesNo(detail.previously_revoked));
    add('Chứng chỉ bị thu hồi lúc xoá', num(detail.revoked_certs));
    add('Quyền (grant) bị xoá theo', num(detail.deleted_grants));
  } else if (action === 'host_allow.add' || action === 'host_allow.remove') {
    add('Mẫu', str(detail.pattern));
    const source = str(detail.source);
    add('Nguồn', source === null ? null : (SOURCE_NAMES[source] ?? source));
    add('Server đang khớp mẫu', num(detail.matching_servers));
    add('Mẫu rộng', yesNo(detail.broad));
    add('Người thêm mẫu', str(detail.created_by_username));
    add('Server không còn khớp mẫu nào', num(detail.affected_servers));
    add('Tên server bị ảnh hưởng', strList(detail.affected_server_names));
    const reason = str(detail.reason);
    add('Lý do từ chối', reason === null ? null : (HOST_ALLOW_DENY_REASONS[reason] ?? reason));
  } else if (action === 'node_client.rotate_secret') {
    add('Đã ghim danh tính node', yesNo(detail.pinned));
    add('Lỗi ghim danh tính node (secret vẫn đã xoay)', str(detail.pin_error));
  }
  return items;
}
