import { describe, expect, it } from 'vitest';
import { decodeJwtPayload, groupsFromAccessToken, isAdminGroup } from './claims';

function jwt(payload: unknown): string {
  const b64 = (o: unknown) =>
    btoa(String.fromCharCode(...new TextEncoder().encode(typeof o === 'string' ? o : JSON.stringify(o))))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
  return `${b64({ alg: 'none' })}.${b64(payload)}.sig`;
}

describe('claims', () => {
  it('đọc groups từ access token (kể cả ký tự UTF-8)', () => {
    const t = jwt({ preferred_username: 'kiên', groups: ['/sshtrust/admins', '/ssh/dev-team'] });
    expect(decodeJwtPayload(t)?.preferred_username).toBe('kiên');
    expect(groupsFromAccessToken(t)).toEqual(['/sshtrust/admins', '/ssh/dev-team']);
  });

  it('token hỏng hoặc thiếu groups => rỗng', () => {
    expect(groupsFromAccessToken('abc')).toEqual([]);
    expect(groupsFromAccessToken('a.!!!.c')).toEqual([]);
    expect(groupsFromAccessToken(jwt({ sub: 'x' }))).toEqual([]);
    expect(groupsFromAccessToken(jwt({ groups: 'admins' }))).toEqual([]);
    expect(groupsFromAccessToken(jwt({ groups: ['a', 1, null] }))).toEqual(['a']);
    expect(decodeJwtPayload(jwt([1, 2]))).toBeNull();
  });

  it('isAdminGroup so khớp chính xác như CA', () => {
    expect(isAdminGroup(['/sshtrust/admins'], '/sshtrust/admins')).toBe(true);
    expect(isAdminGroup(['sshtrust/admins'], '/sshtrust/admins')).toBe(false);
    expect(isAdminGroup(['/sshtrust/admins/sub'], '/sshtrust/admins')).toBe(false);
    expect(isAdminGroup([], '/sshtrust/admins')).toBe(false);
    expect(isAdminGroup(['x'], '')).toBe(false);
  });
});
