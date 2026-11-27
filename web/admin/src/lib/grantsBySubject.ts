import type { Grant, GrantFilter, SubjectType } from '../api/types';
import { subjectKey } from './grantMatrix';

/** Loại chủ thể đang chọn ở màn hình "Theo người dùng / nhóm": '' = tất cả. */
export type SubjectTypeChoice = SubjectType | '';

export interface SubjectGroup {
  key: string;
  type: SubjectType;
  subject: string;
  grants: Grant[];
  /** Số grant đã hết hạn trong nhóm. */
  expired: number;
}

export interface GroupedGrants {
  groups: SubjectGroup[];
  total: number;
  expired: number;
}

/**
 * Nhóm grant theo chủ thể (CA khớp chính xác nên không lọc ở client). Thứ tự ổn định: người dùng trước, nhóm
 * (role) sau; trong mỗi loại theo tên chủ thể (không phân biệt hoa thường rồi so sánh nhị phân để không phụ thuộc
 * locale). Trong một chủ thể: theo tên server, account rồi id.
 */
export function groupGrantsBySubject(grants: readonly Grant[]): GroupedGrants {
  const byKey = new Map<string, SubjectGroup>();
  let expired = 0;
  for (const g of grants) {
    const key = subjectKey(g.subject_type, g.subject);
    let grp = byKey.get(key);
    if (!grp) {
      grp = {
        key,
        type: g.subject_type,
        subject: g.subject,
        grants: [],
        expired: 0,
      };
      byKey.set(key, grp);
    }
    grp.grants.push(g);
    if (g.expired) {
      grp.expired++;
      expired++;
    }
  }
  const groups = [...byKey.values()].sort((a, b) => (a.type !== b.type ? (a.type === 'user' ? -1 : 1) : cmp(a.subject, b.subject)));
  for (const grp of groups) grp.grants.sort(compareGrants);
  return { groups, total: grants.length, expired };
}

export function compareGrants(a: Grant, b: Grant): number {
  return cmp(a.server, b.server) || cmp(a.account, b.account) || cmp(a.id, b.id);
}

function cmp(a: string, b: string): number {
  const la = a.toLowerCase();
  const lb = b.toLowerCase();
  if (la !== lb) return la < lb ? -1 : 1;
  return a === b ? 0 : a < b ? -1 : 1;
}

/** Đọc `type` từ URL: 'user' | 'group', thiếu/sai = tất cả; có `subject` mà thiếu type = 'user' (link cũ). */
export function parseTypeParam(type: string | null, subject: string | null): SubjectTypeChoice {
  if (type === 'user' || type === 'group') return type;
  return subject ? 'user' : '';
}

/** Bộ lọc gửi `GET /v1/admin/grants`: không gửi subject_type/subject khi để trống. */
export function subjectFilter(type: SubjectTypeChoice, subject: string): GrantFilter {
  if (!type) return {};
  return subject ? { subject_type: type, subject } : { subject_type: type };
}

/** Query string của tab: `?view=subject` = tất cả; `type`/`subject` chỉ có khi được chọn. */
export function subjectParams(type: SubjectTypeChoice, subject: string): Record<string, string> {
  return {
    view: 'subject',
    ...(type ? { type } : {}),
    ...(type && subject ? { subject } : {}),
  };
}
