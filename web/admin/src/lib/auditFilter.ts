import type { AuditFilter, AuditResult } from '../api/types';

export const ACTION_GROUPS: { prefix: string; label: string }[] = [
  { prefix: 'ssh.', label: 'Đăng nhập SSH' },
  { prefix: 'cert.', label: 'Cấp cert người dùng' },
  { prefix: 'host_cert.', label: 'Cấp cert máy chủ' },
  { prefix: 'grant.', label: 'Quyền' },
  { prefix: 'server.', label: 'Server' },
  { prefix: 'device.', label: 'Thiết bị' },
  { prefix: 'user.', label: 'Người dùng' },
  { prefix: 'install_session.', label: 'Lệnh cài node' },
  { prefix: 'node_client.', label: 'Client của node' },
  { prefix: 'host_allow.', label: 'Hostname cho host cert' },
];

export const ACTION_LABELS: Record<string, string> = {
  'device.enroll': 'Đăng ký thiết bị',
  'device.approve': 'Duyệt thiết bị',
  'device.revoke': 'Thu hồi thiết bị',
  'device.attest': 'Xác nhận phần cứng thủ công',
  'device.unattest': 'Gỡ xác nhận phần cứng thủ công',
  'device.delete': 'Xoá hẳn thiết bị',
  'device.attest_revoked_policy': 'CA thu hồi cert của thiết bị xác nhận thủ công (cờ tắt)',
  'cert.issue': 'Cấp cert',
  'cert.deny': 'Từ chối cấp cert',
  'host_cert.issue': 'Cấp cert máy chủ',
  'host_cert.deny': 'Từ chối cert máy chủ',
  'server.create': 'Tạo server',
  'server.update': 'Sửa server',
  'server.delete': 'Xóa server',
  'grant.create': 'Cấp quyền',
  'grant.delete': 'Xóa quyền',
  'user.revoke': 'Thu hồi người dùng',
  'ssh.login': 'Đăng nhập SSH',
  'ssh.login_failed': 'Đăng nhập SSH thất bại',
  'install_session.create': 'Tạo lệnh cài node',
  'install_session.consume': 'Lệnh cài node được dùng',
  'node_client.rotate_secret': 'Tạo lại secret của node',
  'host_allow.add': 'Thêm hostname được cấp host cert',
  'host_allow.remove': 'Gỡ hostname được cấp host cert',
};

export const RANGES = ['1h', '24h', '7d', '30d', 'all', 'custom'] as const;
export type Range = (typeof RANGES)[number];
export const DEFAULT_RANGE: Range = '24h';

export const RANGE_LABELS: Record<Range, string> = {
  '1h': '1 giờ qua',
  '24h': '24 giờ qua',
  '7d': '7 ngày qua',
  '30d': '30 ngày qua',
  all: 'Tất cả',
  custom: 'Tùy chọn',
};

const RANGE_MS: Record<string, number> = {
  '1h': 3600_000,
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
};

/** Bộ lọc audit như hiển thị trên URL: khoảng thời gian tương đối (range) hoặc from/to tuyệt đối. */
export interface AuditView extends AuditFilter {
  range: Range;
}

const TEXT_KEYS = ['user', 'actor', 'server', 'account', 'device_id', 'serial', 'source'] as const;
const RESULTS: AuditResult[] = ['ok', 'denied', 'error'];
export const MAX_ACTIONS = 20;

export function parseAuditView(sp: URLSearchParams): AuditView {
  const v: AuditView = { range: DEFAULT_RANGE };
  for (const k of TEXT_KEYS) {
    const val = sp.get(k)?.trim();
    if (val) v[k] = val;
  }
  const actions = sp.getAll('action').map((a) => a.trim()).filter(Boolean).slice(0, MAX_ACTIONS);
  if (actions.length) v.action = actions;
  const result = sp.get('result');
  if (result && (RESULTS as string[]).includes(result)) v.result = result as AuditResult;
  const range = sp.get('range');
  if (range && (RANGES as readonly string[]).includes(range)) v.range = range as Range;
  const from = sp.get('from');
  const to = sp.get('to');
  if (from) v.from = from;
  if (to) v.to = to;
  if ((from || to) && !range) v.range = 'custom';
  return v;
}

/** Ngược lại với parseAuditView; giá trị mặc định (24h) không ghi ra URL cho gọn. */
export function auditViewToParams(v: AuditView): URLSearchParams {
  const sp = new URLSearchParams();
  for (const k of TEXT_KEYS) if (v[k]) sp.set(k, v[k] as string);
  for (const a of v.action ?? []) sp.append('action', a);
  if (v.result) sp.set('result', v.result);
  if (v.range !== DEFAULT_RANGE) sp.set('range', v.range);
  if (v.range === 'custom') {
    if (v.from) sp.set('from', v.from);
    if (v.to) sp.set('to', v.to);
  }
  return sp;
}

/** Chuyển view thành tham số gửi lên API (from/to RFC3339). */
export function resolveAuditFilter(v: AuditView, now: Date = new Date()): AuditFilter {
  const f: AuditFilter = {};
  for (const k of TEXT_KEYS) if (v[k]) f[k] = v[k];
  if (v.action?.length) f.action = v.action;
  if (v.result) f.result = v.result;
  if (v.range === 'custom') {
    if (v.from) f.from = v.from;
    if (v.to) f.to = v.to;
  } else if (v.range !== 'all') {
    const ms = RANGE_MS[v.range];
    if (ms) f.from = new Date(now.getTime() - ms).toISOString();
  }
  return f;
}

/** Kiểm tra from < to (API trả 400 nếu không). Trả thông điệp lỗi tiếng Việt hoặc null. */
export function validateAuditView(v: AuditView): string | null {
  if (v.range === 'custom' && v.from && v.to) {
    const a = Date.parse(v.from);
    const b = Date.parse(v.to);
    if (Number.isNaN(a) || Number.isNaN(b)) return 'Thời gian không hợp lệ.';
    if (a >= b) return '"Từ" phải sớm hơn "Đến".';
  }
  if ((v.action?.length ?? 0) > MAX_ACTIONS) return `Tối đa ${MAX_ACTIONS} hành động.`;
  return null;
}

/** "2026-11-26T09:00" (datetime-local, giờ máy) <-> ISO UTC. */
export function localInputToISO(value: string): string {
  if (!value) return '';
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString();
}

export function isoToLocalInput(iso: string | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
