import type { Grant, Server, SubjectType } from '../api/types';

export interface MatrixSubject {
  key: string;
  type: SubjectType;
  subject: string;
}

export interface Matrix {
  subjects: MatrixSubject[];
  rows: { account: string; cells: (Grant | undefined)[] }[];
}

export const subjectKey = (t: SubjectType, s: string) => `${t}:${s}`;

/** Ma trận account (hàng) x chủ thể (cột) của một server; ô = grant (có thể đã hết hạn). */
export function buildMatrix(server: Pick<Server, 'accounts'>, grants: readonly Grant[]): Matrix {
  const accounts = [...new Set([...server.accounts, ...grants.map((g) => g.account)])].sort();
  const subs = new Map<string, MatrixSubject>();
  const byCell = new Map<string, Grant>();
  for (const g of grants) {
    const key = subjectKey(g.subject_type, g.subject);
    subs.set(key, { key, type: g.subject_type, subject: g.subject });
    byCell.set(`${g.account}\u0000${key}`, g);
  }
  const subjects = [...subs.values()].sort(
    (a, b) => (a.type === b.type ? a.subject.localeCompare(b.subject) : a.type === 'user' ? -1 : 1),
  );
  return {
    subjects,
    rows: accounts.map((account) => ({
      account,
      cells: subjects.map((s) => byCell.get(`${account}\u0000${s.key}`)),
    })),
  };
}
