import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import { describeApiError, isReauthRequired } from './apiErrors';

describe('isReauthRequired', () => {
  it('chỉ 401 có code reauth_required', () => {
    expect(isReauthRequired(new ApiError(401, 'x', undefined, { code: 'reauth_required', maxAgeSeconds: 300 }))).toBe(true);
    expect(isReauthRequired(new ApiError(401, 'x'))).toBe(false);
    expect(isReauthRequired(new ApiError(403, 'x', undefined, { code: 'reauth_required' }))).toBe(false);
    expect(isReauthRequired(new Error('reauth_required'))).toBe(false);
  });
});

describe('describeApiError', () => {
  it('403 keycloak_forbidden nêu quyền theo ngữ cảnh', () => {
    const e = new ApiError(403, 'CA: thiếu', undefined, { code: 'keycloak_forbidden' });
    expect(describeApiError(e, 'directory')).toContain('view-users');
    expect(describeApiError(e, 'clients')).toContain('manage-clients');
  });
  it('403 portal_token_overprivileged: lỗi cấu hình, kèm thông điệp của CA, không phải "không đủ quyền" chung', () => {
    const e = new ApiError(403, 'CA: token portal mang manage-clients', undefined, { code: 'portal_token_overprivileged' });
    const m = describeApiError(e, 'clients');
    expect(m).toContain('CA: token portal mang manage-clients');
    expect(m).toContain('Keycloak');
    expect(m).not.toBe('Bạn không đủ quyền thực hiện thao tác này.');
  });
  it('lỗi khác giữ thông điệp gốc', () => {
    expect(describeApiError(new ApiError(409, 'trùng'), 'clients')).toBe('trùng');
    expect(describeApiError(new ApiError(403, 'Bạn không đủ quyền'), 'clients')).toBe('Bạn không đủ quyền');
    expect(describeApiError(new Error('boom'), 'clients')).toBe('boom');
  });
});
