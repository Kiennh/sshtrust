import { describe, expect, it } from 'vitest';
import {
  everyoneWarning,
  accountError,
  everyoneError,
  formWarnings,
  groupAccountHints,
  needsAck,
  parseTargetParams,
  principalScope,
  targetDeleteNote,
  targetFilter,
  targetKey,
  targetParams,
  targetRequestFields,
  targetSelectionError,
  targetText,
  targetView,
} from './grantTarget';
import { formatTarget, pagerKey, parseTypeParam, subjectFilter, subjectParams, normalizeSubject } from './grantList';
import { validateSubject } from './validate';

const G = 'a'.repeat(32);
const base = { server_id: '', server: '', account: 'deploy', principal: '' };

describe('targetView (grant nhóm/tag có server và principal rỗng)', () => {
  it('server: tên server + link; target_type vắng (CA cũ) = server', () => {
    const v = targetView({ server_id: 's1', server: 'sshd-1' });
    expect(v).toMatchObject({ type: 'server', name: 'sshd-1', link: '/servers/s1' });
  });
  it('nhóm server: tên nhóm hiện tại + link; thiếu tên dùng id; thiếu cả hai báo đã xóa', () => {
    expect(targetView({ ...base, target_type: 'server_group', server_group_id: G, server_group: 'web' })).toMatchObject({
      type: 'server_group',
      name: 'web',
      link: `/server-groups/${G}`,
    });
    expect(targetView({ ...base, target_type: 'server_group', server_group_id: G }).name).toBe(G);
    expect(targetView({ ...base, target_type: 'server_group' }).name).toContain('đã xóa');
  });
  it('tag: link lọc server theo tag (mã hóa)', () => {
    expect(targetView({ ...base, target_type: 'tag', tag: 'web' })).toMatchObject({ type: 'tag', name: 'web', link: '/servers?tag=web' });
  });
  it('targetText', () => {
    expect(targetText({ server_id: 's', server: 'x' })).toBe('server x');
    expect(targetText({ ...base, target_type: 'tag', tag: 'web' })).toBe('tag web');
    expect(targetText({ ...base, target_type: 'server_group', server_group: 'g' })).toBe('nhóm server g');
  });
});

describe('formatTarget / principalScope / targetDeleteNote với grant nhóm/tag', () => {
  it('không dựng "account:" với server rỗng', () => {
    expect(formatTarget({ account: 'deploy', server: '', target_type: 'tag', tag: 'web' })).toBe('deploy@tag:web');
    expect(formatTarget({ account: 'deploy', server: '', target_type: 'server_group', server_group: 'g' })).toBe('deploy@nhóm:g');
    expect(formatTarget({ account: 'ubuntu-dev', server: 'sshd-1' })).toBe('ubuntu-dev:sshd-1');
  });
  it('principal rỗng được thay bằng mô tả phạm vi', () => {
    expect(principalScope({ ...base, target_type: 'tag', tag: 'web' })).toBe('<server>:deploy của mọi server thuộc tag web');
    expect(principalScope({ ...base, server_id: 's', server: 'x', principal: 'x:deploy', target_type: 'server' })).toBe('x:deploy');
  });
  it('ghi chú xóa chỉ có với nhóm/tag', () => {
    expect(targetDeleteNote({ ...base, server_id: 's', server: 'x' })).toBeUndefined();
    expect(targetDeleteNote({ ...base, target_type: 'tag', tag: 'web' })).toContain('MỌI server');
  });
});

describe('bộ lọc mục tiêu <-> URL <-> API', () => {
  const sp = (q: string) => new URLSearchParams(q);
  it('parseTargetParams: giá trị sai bị bỏ', () => {
    expect(parseTargetParams(sp(''))).toEqual({ type: '', group: '', tag: '' });
    expect(parseTargetParams(sp('target=lạ'))).toEqual({ type: '', group: '', tag: '' });
    expect(parseTargetParams(sp(`target=server_group&group=${G}`))).toEqual({ type: 'server_group', group: G, tag: '' });
    expect(parseTargetParams(sp('target=server_group&group=xyz'))).toEqual({ type: 'server_group', group: '', tag: '' });
    expect(parseTargetParams(sp('target=tag&tag=web'))).toEqual({ type: 'tag', group: '', tag: 'web' });
    expect(parseTargetParams(sp('target=tag&tag=WEB'))).toEqual({ type: 'tag', group: '', tag: '' });
    // tham số phụ không thuộc loại đang chọn bị bỏ
    expect(parseTargetParams(sp(`target=tag&group=${G}&tag=a`))).toEqual({ type: 'tag', group: '', tag: 'a' });
  });
  it('targetParams / targetFilter', () => {
    expect(targetParams({ type: '', group: '', tag: '' })).toEqual({});
    expect(targetParams({ type: 'tag', group: '', tag: 'web' })).toEqual({ target: 'tag', tag: 'web' });
    expect(targetParams({ type: 'server_group', group: G, tag: '' })).toEqual({ target: 'server_group', group: G });
    expect(targetFilter({ type: '', group: '', tag: '' })).toEqual({});
    expect(targetFilter({ type: 'server', group: '', tag: '' })).toEqual({ target_type: 'server' });
    expect(targetFilter({ type: 'server_group', group: G, tag: '' })).toEqual({ target_type: 'server_group', server_group_id: G });
    expect(targetFilter({ type: 'server_group', group: '', tag: '' })).toEqual({ target_type: 'server_group' });
    expect(targetFilter({ type: 'tag', group: '', tag: 'web' })).toEqual({ target_type: 'tag', tag: 'web' });
  });
  it('đổi mục tiêu lọc thì khóa phân trang đổi (không dùng lại cursor cũ)', () => {
    const a = pagerKey('', '', 25, targetKey({ type: 'tag', group: '', tag: 'a' }));
    const b = pagerKey('', '', 25, targetKey({ type: 'tag', group: '', tag: 'b' }));
    expect(a).not.toBe(b);
    expect(pagerKey('user', 'alice', 25)).toBe(JSON.stringify(['user', 'alice', 25]));
  });
});

describe('chủ thể everyone ở bộ lọc', () => {
  it('parseTypeParam/subjectFilter/subjectParams/normalizeSubject', () => {
    expect(parseTypeParam('everyone', null)).toBe('everyone');
    expect(subjectFilter('everyone', 'bỏ qua')).toEqual({ subject_type: 'everyone' });
    expect(subjectParams('everyone', 'x')).toEqual({ view: 'subject', type: 'everyone' });
    expect(normalizeSubject('everyone', ' x ')).toBe('');
  });
  it('validateSubject nhận rỗng hoặc "everyone"', () => {
    expect(validateSubject('everyone', '')).toBeNull();
    expect(validateSubject('everyone', 'everyone')).toBeNull();
    expect(validateSubject('everyone', 'alice')).not.toBeNull();
  });
});

describe('form tạo grant', () => {
  it('targetSelectionError theo loại mục tiêu', () => {
    expect(targetSelectionError({ type: 'server', serverId: '', groupId: '', tag: '' })).toBe('Chọn server.');
    expect(targetSelectionError({ type: 'server', serverId: 's', groupId: '', tag: '' })).toBeNull();
    expect(targetSelectionError({ type: 'server_group', serverId: 's', groupId: '', tag: '' })).toBe('Chọn nhóm server.');
    expect(targetSelectionError({ type: 'server_group', serverId: '', groupId: G, tag: '' })).toBeNull();
    expect(targetSelectionError({ type: 'tag', serverId: '', groupId: '', tag: '' })).toBe('Nhập tag.');
    expect(targetSelectionError({ type: 'tag', serverId: '', groupId: '', tag: 'Web' })).toContain('Tag:');
    expect(targetSelectionError({ type: 'tag', serverId: '', groupId: '', tag: 'web' })).toBeNull();
  });
  it('accountError: server phải chọn trong accounts; nhóm/tag chỉ kiểm định dạng', () => {
    expect(accountError('server', 'deploy', ['deploy'])).toBeNull();
    expect(accountError('server', 'deploy', ['app'])).not.toBeNull();
    expect(accountError('tag', 'deploy', undefined)).toBeNull();
    expect(accountError('server_group', 'Deploy', undefined)).not.toBeNull();
    expect(accountError('tag', '', undefined)).not.toBeNull();
  });
  it('targetRequestFields: đúng một trường mục tiêu (CA trả 400 nếu gửi thừa)', () => {
    const sel = { serverId: 's1', groupId: G, tag: 'web' };
    expect(targetRequestFields({ type: 'server', ...sel })).toEqual({ target_type: 'server', server_id: 's1' });
    expect(targetRequestFields({ type: 'server_group', ...sel })).toEqual({ target_type: 'server_group', server_group_id: G });
    expect(targetRequestFields({ type: 'tag', ...sel })).toEqual({ target_type: 'tag', tag: 'web' });
  });
  it('groupAccountHints: hợp account của thành viên', () => {
    const group = { servers: [{ id: '1', name: 'a', env: 'dev' as const }, { id: '2', name: 'b', env: 'dev' as const }] };
    const all = [
      { id: '1', accounts: ['deploy', 'app'] },
      { id: '2', accounts: ['deploy'] },
      { id: '3', accounts: ['zzz'] },
    ];
    expect(groupAccountHints(group, all)).toEqual(['app', 'deploy']);
    expect(groupAccountHints(undefined, all)).toEqual([]);
  });
});

describe('everyone: cảnh báo và chặn sớm', () => {
  it('chặn root; chặn server prod khi mục tiêu là server; nhóm/tag cho phép (policy bỏ qua principal prod)', () => {
    expect(everyoneError('server', 'root', 'dev')).toContain('root');
    expect(everyoneError('tag', 'root', undefined)).toContain('root');
    expect(everyoneError('server', 'ro', 'prod')).toContain('prod');
    expect(everyoneError('server', 'ro', 'staging')).toBeNull();
    expect(everyoneError('server_group', 'ro', undefined)).toBeNull();
    expect(everyoneError('tag', 'ro', undefined)).toBeNull();
  });
  it('cảnh báo everyone nêu rõ không áp dụng prod/root/sensitive và buộc tick xác nhận', () => {
    const w = formWarnings('tag', undefined, 'ro', 'everyone');
    expect(w.some((x) => x.kind === 'everyone' && x.text === everyoneWarning())).toBe(true);
    expect(everyoneWarning()).toMatch(/prod/);
    expect(everyoneWarning()).toMatch(/root/);
    expect(everyoneWarning()).toMatch(/sensitive/);
    expect(needsAck(w)).toBe(true);
  });
  it('nhóm/tag thường chỉ có lời nhắc mục tiêu động (không buộc xác nhận); prod/root như cũ', () => {
    const w = formWarnings('server_group', undefined, 'deploy', 'user');
    expect(w.map((x) => x.kind)).toEqual(['target']);
    expect(needsAck(w)).toBe(false);
    expect(needsAck(formWarnings('tag', undefined, 'root', 'user'))).toBe(true);
    expect(needsAck(formWarnings('server', { env: 'prod', name: 'p' }, 'app', 'user'))).toBe(true);
    expect(formWarnings('server', { env: 'dev', name: 'd' }, 'app', 'user')).toEqual([]);
  });
});
