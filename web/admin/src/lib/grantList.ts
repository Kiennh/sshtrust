import type { Grant, GrantFilter, SubjectType } from '../api/types';
import i18n from '../i18n';

/** Loại chủ thể đang chọn ở màn hình "Theo người dùng / nhóm / role / thiết bị": '' = tất cả. */
export type SubjectTypeChoice = SubjectType | '';

/** Kích thước trang chọn được (CA nhận limit 1..500). */
export const PAGE_SIZES = [25, 50, 100] as const;
export const DEFAULT_PAGE_SIZE = 25;

/** Đọc `type` từ URL: 'user' | 'group' | 'role' | 'device', thiếu/sai = tất cả; có `subject` mà thiếu type = 'user' (link cũ). */
export function parseTypeParam(type: string | null, subject: string | null): SubjectTypeChoice {
  if (type === 'user' || type === 'group' || type === 'role' || type === 'device' || type === 'everyone') return type;
  return subject ? 'user' : '';
}

/** Bộ lọc gửi `GET /v1/admin/grants`: không gửi subject_type/subject khi để trống. */
export function subjectFilter(type: SubjectTypeChoice, subject: string): GrantFilter {
  if (!type) return {};
  // everyone không có chủ thể cụ thể để lọc.
  if (type === 'everyone') return { subject_type: type };
  return subject ? { subject_type: type, subject } : { subject_type: type };
}

/** Query string của tab: `?view=subject` = tất cả; `type`/`subject` chỉ có khi được chọn. */
export function subjectParams(type: SubjectTypeChoice, subject: string): Record<string, string> {
  return {
    view: 'subject',
    ...(type ? { type } : {}),
    ...(type && type !== 'everyone' && subject ? { subject } : {}),
  };
}

/** Chuẩn hóa chủ thể người dùng nhập: bỏ khoảng trắng; ID thiết bị (hex) đưa về chữ thường. */
export function normalizeSubject(type: SubjectTypeChoice, raw: string): string {
  const s = raw.trim();
  if (type === 'everyone') return '';
  return type === 'device' ? s.toLowerCase() : s;
}

/** Nhãn đích gọn của một grant: `{account}:{server}` (vd. `ubuntu-dev:sshd-1`). Lưu ý ngược với principal `server:account`. */
export function formatTarget(g: Pick<Grant, 'account' | 'server'> & Partial<Pick<Grant, 'target_type' | 'server_group' | 'server_group_id' | 'tag'>>): string {
  // Grant nhóm/tag (0.10.0) có `server` rỗng: nhãn theo mục tiêu thay vì "account:".
  if (g.target_type === 'server_group') return i18n.t('grantList.groupTarget', { account: g.account, group: g.server_group || g.server_group_id || '' });
  if (g.target_type === 'tag') return `${g.account}@tag:${g.tag ?? ''}`;
  return `${g.account}:${g.server}`;
}

/** Chỉ số (1-based) của phần tử đầu/cuối trang để hiển thị "X–Y trong tổng N"; trang rỗng => null. */
export function pageRange(pageIndex: number, pageSize: number, count: number): { from: number; to: number } | null {
  if (count <= 0) return null;
  const from = pageIndex * pageSize + 1;
  return { from, to: from + count - 1 };
}

/** Dòng trạng thái phân trang, vd. "Hiển thị 26–50 trong tổng 120 quyền." (không có tổng nếu CA/CORS không trả). */
export function describePage(range: { from: number; to: number } | null, total: number | undefined): string {
  if (!range) return total === 0 || total === undefined ? i18n.t('grantList.noneOnPage') : i18n.t('grantList.noneOnPageTotal', { total });
  const span = range.from === range.to ? `${range.from}` : `${range.from}–${range.to}`;
  return total === undefined ? i18n.t('grantList.showing', { span }) : i18n.t('grantList.showingTotal', { span, total });
}

/** Số quyền đã hết hạn trong một trang (hiển thị phụ; tổng toàn bộ không có từ CA). */
export function countExpired(grants: readonly Grant[]): number {
  return grants.filter((g) => g.expired).length;
}

/** Trạng thái con trỏ của bảng phân trang: `cursors[i]` là cursor để tải trang i (trang 0 không có cursor). */
export interface PagerState {
  /** Khóa bộ lọc + kích thước trang mà `cursors` thuộc về; khác khóa hiện tại => bắt đầu lại từ trang đầu. */
  key: string;
  cursors: (string | undefined)[];
}

export const pagerStart = (key: string): PagerState => ({ key, cursors: [undefined] });

/** Trạng thái hiệu lực theo khóa hiện tại: đổi bộ lọc/kích thước thì về trang đầu (không dùng cursor của bộ lọc cũ). */
export function pagerFor(state: PagerState, key: string): PagerState {
  return state.key === key ? state : pagerStart(key);
}

export const pagerIndex = (s: PagerState) => s.cursors.length - 1;
export const pagerCursor = (s: PagerState) => s.cursors[s.cursors.length - 1];

export function pagerNext(s: PagerState, nextCursor: string | undefined): PagerState {
  return nextCursor ? { key: s.key, cursors: [...s.cursors, nextCursor] } : s;
}

export function pagerPrev(s: PagerState): PagerState {
  return s.cursors.length > 1 ? { key: s.key, cursors: s.cursors.slice(0, -1) } : s;
}

/** Khóa bộ lọc để so sánh: đổi bất kỳ phần nào => quay về trang đầu. */
export function pagerKey(type: SubjectTypeChoice, subject: string, pageSize: number, target = ''): string {
  return JSON.stringify(target ? [type, subject, pageSize, target] : [type, subject, pageSize]);
}
