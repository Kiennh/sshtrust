import { describe, expect, it } from 'vitest';
import { chooseToken, isAdminPath, routeKey, shouldRetryWithElevated } from './tokenChoice';

describe('chooseToken', () => {
  it('cần token nâng quyền và có => dùng nó', () => {
    expect(chooseToken({ wantElevated: true, elevated: 'E', normal: 'N' })).toEqual({ token: 'E', elevated: true });
  });
  it('cần nhưng chưa có (null/rỗng) => token thường', () => {
    expect(chooseToken({ wantElevated: true, elevated: null, normal: 'N' })).toEqual({ token: 'N', elevated: false });
    expect(chooseToken({ wantElevated: true, elevated: '', normal: 'N' })).toEqual({ token: 'N', elevated: false });
    expect(chooseToken({ wantElevated: true, elevated: undefined, normal: 'N' })).toEqual({ token: 'N', elevated: false });
  });
  it('không cần => token thường dù đang có token nâng quyền', () => {
    expect(chooseToken({ wantElevated: false, elevated: 'E', normal: 'N' })).toEqual({ token: 'N', elevated: false });
    expect(chooseToken({ wantElevated: false, elevated: 'E', normal: null })).toEqual({ token: null, elevated: false });
  });
});

describe('routeKey / isAdminPath', () => {
  it('khóa route bỏ query và chuẩn hóa method', () => {
    expect(routeKey('get', '/v1/admin/directory/users?q=ab&limit=10')).toBe('GET /v1/admin/directory/users');
  });
  it('chỉ /v1/admin/*', () => {
    expect(isAdminPath('/v1/admin/servers')).toBe(true);
    expect(isAdminPath('/v1/devices/d1/revoke')).toBe(false);
    expect(isAdminPath('/v1/adminx')).toBe(false);
  });
});

describe('shouldRetryWithElevated', () => {
  const base = { status: 403, code: 'keycloak_forbidden', usedElevated: false, path: '/v1/admin/directory/users', hasElevated: true };
  it('403 keycloak_forbidden của token thường khi có token nâng quyền', () => {
    expect(shouldRetryWithElevated(base)).toBe(true);
  });
  it('không thử lại khi: đã dùng token nâng quyền, không có token, mã khác, trạng thái khác, ngoài /v1/admin', () => {
    expect(shouldRetryWithElevated({ ...base, usedElevated: true })).toBe(false);
    expect(shouldRetryWithElevated({ ...base, hasElevated: false })).toBe(false);
    expect(shouldRetryWithElevated({ ...base, code: 'auth_time_missing' })).toBe(false);
    expect(shouldRetryWithElevated({ ...base, code: 'portal_token_overprivileged' })).toBe(false);
    expect(shouldRetryWithElevated({ ...base, status: 401 })).toBe(false);
    expect(shouldRetryWithElevated({ ...base, path: '/v1/devices/d/revoke' })).toBe(false);
  });
});
