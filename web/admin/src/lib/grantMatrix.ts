import type { Grant, Server, SubjectType } from '../api/types';
import { subjectView, type SubjectView } from './grantSubject';

export interface MatrixSubject {
  key: string;
  type: SubjectType;
  subject: string;
  /** Nhãn cột (tên thiết bị + chủ, trạng thái...). */
  view: SubjectView;
}

export interface Matrix {
  subjects: MatrixSubject[];
  rows: { account: string; cells: (Grant | undefined)[] }[];
}

export const subjectKey = (t: SubjectType, s: string) => `${t}:${s}`;

const TYPE_ORDER: Record<SubjectType, number> = { user: 0, group: 1, role: 2, device: 3, everyone: 4 };

/** Ma trận account (hàng) x chủ thể (cột) của một server; ô = grant (có thể đã hết hạn). Cột: người dùng, nhóm, thiết bị. */
export function buildMatrix(server: Pick<Server, 'accounts'>, grants: readonly Grant[]): Matrix {
  const accounts = [...new Set([...server.accounts, ...grants.map((g) => g.account)])].sort();
  const subs = new Map<string, MatrixSubject>();
  const byCell = new Map<string, Grant>();
  for (const g of grants) {
    const key = subjectKey(g.subject_type, g.subject);
    // Thông tin thiết bị (tên/chủ/trạng thái) như nhau ở mọi grant của cùng thiết bị: lấy cái đầu tiên.
    if (!subs.has(key)) subs.set(key, { key, type: g.subject_type, subject: g.subject, view: subjectView(g) });
    byCell.set(`${g.account}\u0000${key}`, g);
  }
  const subjects = [...subs.values()].sort(
    (a, b) =>
      TYPE_ORDER[a.type] - TYPE_ORDER[b.type] ||
      a.view.primary.localeCompare(b.view.primary) ||
      a.subject.localeCompare(b.subject),
  );
  return {
    subjects,
    rows: accounts.map((account) => ({
      account,
      cells: subjects.map((s) => byCell.get(`${account}\u0000${s.key}`)),
    })),
  };
}
