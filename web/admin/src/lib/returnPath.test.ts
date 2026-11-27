import { describe, expect, it } from 'vitest';
import { decodeLoginState, encodeLoginState, safeReturnPath } from './returnPath';
import { safeReturnPath as fromProvider } from '../auth/AuthProvider';

describe('safeReturnPath', () => {
  it('giữ nguyên hành vi chống open redirect', () => {
    expect(safeReturnPath('/audit?user=a')).toBe('/audit?user=a');
    expect(safeReturnPath('//evil.com')).toBe('/');
    expect(safeReturnPath('/\\evil.com')).toBe('/');
    expect(safeReturnPath('https://evil.com')).toBe('/');
    expect(safeReturnPath('/auth/callback')).toBe('/');
    expect(safeReturnPath({ path: '/x' })).toBe('/');
    expect(safeReturnPath(undefined)).toBe('/');
  });
  it('AuthProvider vẫn export cùng hàm', () => {
    expect(fromProvider).toBe(safeReturnPath);
  });
});

describe('login state', () => {
  it('đăng nhập thường giữ chuỗi đường dẫn', () => {
    expect(encodeLoginState('/servers/1', false)).toBe('/servers/1');
    expect(decodeLoginState('/servers/1')).toEqual({ path: '/servers/1', reauthenticated: false });
  });
  it('đăng nhập lại mang cờ reauth', () => {
    const st = encodeLoginState('/grants?server=s1', true);
    expect(st).toEqual({ path: '/grants?server=s1', reauth: true });
    expect(decodeLoginState(JSON.parse(JSON.stringify(st)))).toEqual({ path: '/grants?server=s1', reauthenticated: true });
  });
  it('đường dẫn độc hại bị chặn ở cả hai chiều mã hóa và giải mã', () => {
    expect(encodeLoginState('//evil.com', true)).toEqual({ path: '/', reauth: true });
    expect(decodeLoginState({ path: 'https://evil.com', reauth: true })).toEqual({ path: '/', reauthenticated: true });
    expect(decodeLoginState({ path: '/auth/callback', reauth: 'yes' })).toEqual({ path: '/', reauthenticated: false });
    expect(decodeLoginState(null)).toEqual({ path: '/', reauthenticated: false });
    expect(decodeLoginState(['/x'])).toEqual({ path: '/', reauthenticated: false });
  });
});
