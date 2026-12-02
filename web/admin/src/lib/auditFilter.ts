import type { AuditFilter, AuditResult } from '../api/types';
import { tKey } from '../i18n';

export const ACTION_GROUPS: { prefix: string; labelKey: string }[] = [
  { prefix: 'ssh.', labelKey: 'auditFilter.groups.ssh' },
  { prefix: 'cert.', labelKey: 'auditFilter.groups.cert' },
  { prefix: 'host_cert.', labelKey: 'auditFilter.groups.hostCert' },
  { prefix: 'grant.', labelKey: 'auditFilter.groups.grant' },
  { prefix: 'server.', labelKey: 'auditFilter.groups.server' },
  { prefix: 'device.', labelKey: 'auditFilter.groups.device' },
  { prefix: 'user.', labelKey: 'auditFilter.groups.user' },
  { prefix: 'install_session.', labelKey: 'auditFilter.groups.installSession' },
  { prefix: 'node_client.', labelKey: 'auditFilter.groups.nodeClient' },
  { prefix: 'host_allow.', labelKey: 'auditFilter.groups.hostAllow' },
];

/** Khóa nhãn cho từng sự kiện audit đã biết; sự kiện lạ hiện nguyên văn (docs/i18n.md). */
const ACTION_LABEL_KEYS: Record<string, string> = {
  'device.enroll': 'auditFilter.actions.deviceEnroll',
  'device.approve': 'auditFilter.actions.deviceApprove',
  'device.revoke': 'auditFilter.actions.deviceRevoke',
  'device.attest': 'auditFilter.actions.deviceAttest',
  'device.unattest': 'auditFilter.actions.deviceUnattest',
  'device.delete': 'auditFilter.actions.deviceDelete',
  'device.attest_revoked_policy': 'auditFilter.actions.deviceAttestRevokedPolicy',
  'cert.issue': 'auditFilter.actions.certIssue',
  'cert.deny': 'auditFilter.actions.certDeny',
  'host_cert.issue': 'auditFilter.actions.hostCertIssue',
  'host_cert.deny': 'auditFilter.actions.hostCertDeny',
  'server.create': 'auditFilter.actions.serverCreate',
  'server.update': 'auditFilter.actions.serverUpdate',
  'server.delete': 'auditFilter.actions.serverDelete',
  'grant.create': 'auditFilter.actions.grantCreate',
  'grant.delete': 'auditFilter.actions.grantDelete',
  'user.revoke': 'auditFilter.actions.userRevoke',
  'ssh.login': 'auditFilter.actions.sshLogin',
  'ssh.login_failed': 'auditFilter.actions.sshLoginFailed',
  'install_session.create': 'auditFilter.actions.installSessionCreate',
  'install_session.consume': 'auditFilter.actions.installSessionConsume',
  'node_client.rotate_secret': 'auditFilter.actions.nodeClientRotateSecret',
  'host_allow.add': 'auditFilter.actions.hostAllowAdd',
  'host_allow.remove': 'auditFilter.actions.hostAllowRemove',
};

/** Nhãn hiển thị của một sự kiện audit (theo ngôn ngữ đang chọn); sự kiện không có nhãn thì giữ nguyên. */
export function actionLabel(action: string): string {
  const key = ACTION_LABEL_KEYS[action];
  return key ? tKey(key) : action;
}

export const RANGES = ['1h', '24h', '7d', '30d', 'all', 'custom'] as const;
export type Range = (typeof RANGES)[number];
export const DEFAULT_RANGE: Range = '24h';

const RANGE_LABEL_KEYS: Record<Range, string> = {
  '1h': 'auditFilter.ranges.1h',
  '24h': 'auditFilter.ranges.24h',
  '7d': 'auditFilter.ranges.7d',
  '30d': 'auditFilter.ranges.30d',
  all: 'auditFilter.ranges.all',
  custom: 'auditFilter.ranges.custom',
};

export function rangeLabel(range: Range): string {
  return tKey(RANGE_LABEL_KEYS[range]);
}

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

/** Kiểm tra from < to (API trả 400 nếu không). Trả thông điệp lỗi (theo ngôn ngữ đang chọn) hoặc null. */
export function validateAuditView(v: AuditView): string | null {
  if (v.range === 'custom' && v.from && v.to) {
    const a = Date.parse(v.from);
    const b = Date.parse(v.to);
    if (Number.isNaN(a) || Number.isNaN(b)) return tKey('auditFilter.invalidTime');
    if (a >= b) return tKey('auditFilter.fromBeforeTo');
  }
  if ((v.action?.length ?? 0) > MAX_ACTIONS) return tKey('auditFilter.maxActions', { max: MAX_ACTIONS });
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
