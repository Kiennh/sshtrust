import { describe, expect, it } from 'vitest';
import type { Grant } from '../api/types';
import { groupGrantsBySubject, parseTypeParam, subjectFilter, subjectParams } from './grantsBySubject';

let n = 0;
const g = (over: Partial<Grant>): Grant => ({
  id: String(++n).padStart(4, '0'),
  server_id: 'a'.repeat(32),
  server: 'web-1',
  account: 'deploy',
  principal: 'web-1:deploy',
  subject_type: 'user',
  subject: 'alice',
  expired: false,
  reason: '',
  created_by: 'admin',
  created_at: '2026-01-01T00:00:00Z',
  ...over,
});

describe('groupGrantsBySubject', () => {
  it('rỗng', () => {
    expect(groupGrantsBySubject([])).toEqual({
      groups: [],
      total: 0,
      expired: 0,
    });
  });

  it('người dùng trước nhóm, theo tên, không phân biệt hoa thường', () => {
    const r = groupGrantsBySubject([
      g({ subject_type: 'group', subject: 'ops' }),
      g({ subject: 'bob' }),
      g({ subject_type: 'group', subject: 'dev' }),
      g({ subject: 'Alice' }),
      g({ subject: 'carol' }),
    ]);
    expect(r.groups.map((x) => `${x.type}:${x.subject}`)).toEqual(['user:Alice', 'user:bob', 'user:carol', 'group:dev', 'group:ops']);
  });

  it('user và group cùng tên là hai chủ thể khác nhau', () => {
    const r = groupGrantsBySubject([g({ subject: 'ops' }), g({ subject_type: 'group', subject: 'ops' })]);
    expect(r.groups).toHaveLength(2);
    expect(r.groups[0]!.type).toBe('user');
  });

  it('đếm tổng và hết hạn; sắp grant theo server, account, id; ổn định giữa các lần gọi', () => {
    const input = [
      g({ id: 'c', server: 'db', account: 'root', expired: true }),
      g({ id: 'b', server: 'web', account: 'deploy' }),
      g({ id: 'a', server: 'db', account: 'app' }),
      g({ id: 'd', server: 'db', account: 'app', subject: 'zed' }),
    ];
    const r = groupGrantsBySubject(input);
    expect(r.total).toBe(4);
    expect(r.expired).toBe(1);
    const alice = r.groups[0]!;
    expect(alice.subject).toBe('alice');
    expect(alice.expired).toBe(1);
    expect(alice.grants.map((x) => x.id)).toEqual(['a', 'c', 'b']);
    expect(groupGrantsBySubject([...input].reverse())).toEqual(r);
    expect(input.map((x) => x.id)).toEqual(['c', 'b', 'a', 'd']); // không đổi đầu vào
  });
});

describe('URL <-> bộ lọc', () => {
  it('parseTypeParam', () => {
    expect(parseTypeParam(null, null)).toBe('');
    expect(parseTypeParam('user', null)).toBe('user');
    expect(parseTypeParam('group', 'ops')).toBe('group');
    expect(parseTypeParam('xxx', null)).toBe('');
    expect(parseTypeParam(null, 'alice')).toBe('user');
  });

  it('subjectFilter không gửi tham số thừa', () => {
    expect(subjectFilter('', '')).toEqual({});
    expect(subjectFilter('', 'alice')).toEqual({});
    expect(subjectFilter('group', '')).toEqual({ subject_type: 'group' });
    expect(subjectFilter('user', 'alice')).toEqual({
      subject_type: 'user',
      subject: 'alice',
    });
  });

  it('subjectParams', () => {
    expect(subjectParams('', '')).toEqual({ view: 'subject' });
    expect(subjectParams('user', '')).toEqual({
      view: 'subject',
      type: 'user',
    });
    expect(subjectParams('user', 'alice')).toEqual({
      view: 'subject',
      type: 'user',
      subject: 'alice',
    });
  });
});
