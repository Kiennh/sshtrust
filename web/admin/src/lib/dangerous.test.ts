import { describe, expect, it } from 'vitest';
import { dangerRule, needsElevatedToken, serverUpdateIsDangerous } from './dangerous';

describe('danh sách thao tác nguy hiểm (9)', () => {
  it('thao tác luôn nguy hiểm', () => {
    expect(needsElevatedToken('DELETE', '/v1/admin/servers/abc')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/servers/abc/install-sessions')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/grants')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/servers/abc/node-client/rotate-secret')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/devices/d1/approve')).toBe(true);
    expect(needsElevatedToken('POST', '/v1/admin/devices/d1/attest')).toBe(true);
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
});
