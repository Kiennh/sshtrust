import { describe, expect, it } from 'vitest';
import { loadConfig } from './config';

const base = { VITE_CA_URL: 'http://ca.test/', VITE_OIDC_ISSUER: 'http://kc.test/realms/x', VITE_OIDC_CLIENT_ID: 'sshtrust-admin' };

describe('loadConfig: client nâng quyền', () => {
  it('không đặt VITE_OIDC_ELEVATED_CLIENT_ID => không có oidcElevatedClientId (hành vi cũ)', () => {
    const c = loadConfig(base);
    expect(c.oidcElevatedClientId).toBeUndefined();
    expect(loadConfig({ ...base, VITE_OIDC_ELEVATED_CLIENT_ID: '  ' }).oidcElevatedClientId).toBeUndefined();
  });
  it('đặt thì lấy (đã trim)', () => {
    expect(loadConfig({ ...base, VITE_OIDC_ELEVATED_CLIENT_ID: ' sshtrust-admin-elevated ' }).oidcElevatedClientId).toBe('sshtrust-admin-elevated');
  });
  it('trùng client thường => lỗi', () => {
    expect(() => loadConfig({ ...base, VITE_OIDC_ELEVATED_CLIENT_ID: 'sshtrust-admin' })).toThrow(/khác/);
  });
});
