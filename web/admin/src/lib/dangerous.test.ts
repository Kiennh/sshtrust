import { describe, expect, it } from 'vitest';
import { accountsAdded, dangerRule, needsElevatedToken, serverCreateIsDangerous, serverUpdateIsDangerous } from './dangerous';

describe('danh sách thao tác nguy hiểm', () => {
  it('thao tác luôn nguy hiểm', () => {
    expect(needsElevatedToken('DELETE', '/v1/admin/servers/abc')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/servers/abc/install-sessions')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/grants')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/servers/abc/node-client/rotate-secret')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/devices/d1/approve')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/devices/d1/attest')).toBe(true);
  });
  it('xoá hẳn thiết bị (DELETE /v1/admin/devices/{id}) là thao tác nguy hiểm; thu hồi thì không', () => {
    expect(dangerRule('DELETE', '/v1/admin/devices/d1')).toBe('always');
    expect(needsElevatedToken('DELETE', '/v1/admin/devices/d1')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/devices/d1/revoke', true)).toBe(false);
  });
  it('thêm/gỡ mẫu host_allow luôn nguy hiểm, kể cả khi đường dẫn mang query ?pattern=', () => {
    expect(dangerRule('POST', '/v1/admin/host-allow')).toBe('always');
    expect(dangerRule('DELETE', '/v1/admin/host-allow?pattern=%2A.prod.evg.internal')).toBe('always');
    expect(needsElevatedToken('POST', '/v1/admin/host-allow')).toBe(true);
    expect(needsElevatedToken('DELETE', '/v1/admin/host-allow?pattern=ads3')).toBe(true);
    // Đọc danh sách không cần đăng nhập lại.
    expect(dangerRule('GET', '/v1/admin/host-allow')).toBeNull();
    expect(needsElevatedToken('GET', '/v1/admin/host-allow', true)).toBe(false);
  });
  it('gỡ xác nhận phần cứng (DELETE attest) chỉ rút quyền: không cần token nâng quyền', () => {
    expect(dangerRule('DELETE', '/v1/admin/devices/d1/attest')).toBeNull();
    expect(needsElevatedToken('DELETE', '/v1/admin/devices/d1/attest', true)).toBe(false);
  });
  it('POST/PUT server chỉ nguy hiểm khi nơi gọi báo có điều kiện', () => {
    expect(dangerRule('POST', '/v1/admin/servers')).toBe('conditional');
    expect(dangerRule('PUT', '/v1/admin/servers/abc')).toBe('conditional');
    expect(needsElevatedToken('POST', '/v1/admin/servers')).toBe(false);
    expect(needsElevatedToken('POST', '/v1/admin/servers', true)).toBe(true);
    expect(needsElevatedToken('PUT', '/v1/admin/servers/abc')).toBe(false);
    expect(needsElevatedToken('PUT', '/v1/admin/servers/abc', true)).toBe(true);
  });
  it('thêm server vào nhóm luôn nguy hiểm; bớt/xóa nhóm/tạo/đổi tên thì không', () => {
    expect(dangerRule('POST', '/v1/admin/server-groups/g1/members')).toBe('always');
    expect(needsElevatedToken('POST', '/v1/admin/server-groups/g1/members')).toBe(true);
    for (const [m, p] of [
      ['POST', '/v1/admin/server-groups'],
      ['PUT', '/v1/admin/server-groups/g1'],
      ['DELETE', '/v1/admin/server-groups/g1'],
      ['DELETE', '/v1/admin/server-groups/g1/members/s1'],
      ['GET', '/v1/admin/server-groups'],
      ['GET', '/v1/admin/tags'],
    ] as const) {
      expect(needsElevatedToken(m, p, true), `${m} ${p}`).toBe(false);
    }
  });
  it('đặt tag chỉ nguy hiểm khi có thêm tag mới (điều kiện do nơi gọi quyết định)', () => {
    expect(dangerRule('PUT', '/v1/admin/servers/s1/tags')).toBe('conditional');
    expect(needsElevatedToken('PUT', '/v1/admin/servers/s1/tags')).toBe(false);
    expect(needsElevatedToken('PUT', '/v1/admin/servers/s1/tags', true)).toBe(true);
  });
  it('thao tác thường dùng token thường', () => {
    for (const [m, p] of [
      ['GET', '/v1/admin/servers'],
      ['GET', '/v1/admin/servers/abc'],
      ['GET', '/v1/admin/features'],
      ['GET', '/v1/admin/directory/users?q=ab'],
      ['GET', '/v1/admin/grants'],
      ['DELETE', '/v1/admin/grants/g1'],
      ['POST', '/v1/admin/users/sub1/revoke'],
      ['POST', '/v1/devices/d1/revoke'],
      ['GET', '/v1/admin/audit?limit=1'],
    ] as const) {
      expect(needsElevatedToken(m, p, true), `${m} ${p}`).toBe(false);
    }
  });
  it('serverUpdateIsDangerous: đổi node_client hoặc env', () => {
    const cur = { node_client: 'n1', env: 'dev' as const };
    expect(serverUpdateIsDangerous(cur, { node_client: 'n1', env: 'dev' })).toBe(false);
    expect(serverUpdateIsDangerous(cur, { node_client: 'n2', env: 'dev' })).toBe(true);
    expect(serverUpdateIsDangerous(cur, { node_client: 'n1', env: 'prod' })).toBe(true);
    expect(serverUpdateIsDangerous({ node_client: '', env: 'dev' }, { env: 'dev' })).toBe(false);
  });
  it('serverUpdateIsDangerous: đổi hostname chỉ nguy hiểm khi host_allow bật và server có node_client', () => {
    const cur = { node_client: 'n1', env: 'dev' as const, hostname: 'a.evg.internal' };
    const same = { node_client: 'n1', env: 'dev' as const, hostname: 'a.evg.internal' };
    const moved = { ...same, hostname: 'b.evg.internal' };
    expect(serverUpdateIsDangerous(cur, moved)).toBe(false); // host_allow tắt
    expect(serverUpdateIsDangerous(cur, moved, true)).toBe(true);
    expect(serverUpdateIsDangerous(cur, same, true)).toBe(false);
    // chuẩn hóa như CA: hoa/thường, dấu chấm cuối, khoảng trắng không phải thay đổi
    expect(serverUpdateIsDangerous(cur, { ...same, hostname: ' A.evg.internal. ' }, true)).toBe(false);
    // server không có node_client: hostname đổi không nguy hiểm
    expect(serverUpdateIsDangerous({ node_client: '', env: 'dev', hostname: 'a' }, { node_client: '', env: 'dev', hostname: 'b' }, true)).toBe(false);
  });
  it('serverCreateIsDangerous: provision, hoặc gắn node_client có sẵn khi host_allow bật', () => {
    expect(serverCreateIsDangerous({ node_client: 'n1', provision_node_client: true }, false)).toBe(true);
    expect(serverCreateIsDangerous({ node_client: 'n1' }, false)).toBe(false);
    expect(serverCreateIsDangerous({ node_client: 'n1' }, true)).toBe(true);
    expect(serverCreateIsDangerous({ node_client: '  ' }, true)).toBe(false);
    expect(serverCreateIsDangerous({}, true)).toBe(false);
  });
});

describe('thêm account (0.10.0)', () => {
  it('accountsAdded: chỉ khi có account mới; bớt/giữ nguyên thì không', () => {
    expect(accountsAdded(['a'], ['a', 'b'])).toBe(true);
    expect(accountsAdded(['a', 'b'], ['a'])).toBe(false);
    expect(accountsAdded(['a'], ['a'])).toBe(false);
    expect(accountsAdded(['a', 'b'], ['b', 'c'])).toBe(true);
    expect(accountsAdded([], ['a'])).toBe(true);
    expect(accountsAdded(undefined, ['a'])).toBe(false);
  });
  it('serverUpdateIsDangerous: account mới => nguy hiểm dù node_client/env không đổi', () => {
    const cur = { node_client: 'n1', env: 'dev' as const, accounts: ['a'] };
    expect(serverUpdateIsDangerous(cur, { node_client: 'n1', env: 'dev', accounts: ['a'] })).toBe(false);
    expect(serverUpdateIsDangerous(cur, { node_client: 'n1', env: 'dev', accounts: [] })).toBe(false);
    expect(serverUpdateIsDangerous(cur, { node_client: 'n1', env: 'dev', accounts: ['a', 'b'] })).toBe(true);
  });
});
