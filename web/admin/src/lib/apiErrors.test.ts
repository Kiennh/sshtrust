import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import { canElevateToFix, describeApiError, describeGrantError, isReauthRequired, toShownError } from './apiErrors';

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

describe('canElevateToFix / toShownError', () => {
  const forbidden = (usedElevatedToken?: boolean) =>
    new ApiError(403, 'CA: thiếu', undefined, { code: 'keycloak_forbidden', usedElevatedToken });
  it('403 keycloak_forbidden của token thường => đề nghị nút đăng nhập lấy quyền', () => {
    expect(canElevateToFix(forbidden())).toBe(true);
    expect(toShownError(forbidden(), 'm')).toEqual({ message: 'm', canElevate: true });
  });
  it('đã dùng token nâng quyền mà vẫn thiếu quyền => không đề nghị (đăng nhập lại không đổi gì)', () => {
    expect(canElevateToFix(forbidden(true))).toBe(false);
  });
  it('mã/trạng thái khác, hay lỗi không phải ApiError => không', () => {
    for (const code of ['auth_time_missing', 'portal_token_overprivileged', undefined]) {
      expect(canElevateToFix(new ApiError(403, 'x', undefined, { code }))).toBe(false);
    }
    expect(canElevateToFix(new ApiError(401, 'x', undefined, { code: 'keycloak_forbidden' }))).toBe(false);
    expect(canElevateToFix(new ApiError(502, 'x'))).toBe(false);
    expect(canElevateToFix(new Error('keycloak_forbidden'))).toBe(false);
    expect(canElevateToFix(undefined)).toBe(false);
  });
});

describe('describeGrantError', () => {
  it('device_not_found (400) và device_revoked (409) thành tiếng Việt rõ ràng, không lộ mã', () => {
    const nf = describeGrantError(new ApiError(400, 'device not found', undefined, { code: 'device_not_found' }), 'device');
    expect(nf).toContain('Không tìm thấy thiết bị');
    const rv = describeGrantError(new ApiError(409, 'revoked', undefined, { code: 'device_revoked' }), 'device');
    expect(rv).toContain('thu hồi');
    expect(rv).not.toContain('device_revoked');
  });
  it('409 trùng (không có code) của thiết bị: thông điệp trùng riêng cho thiết bị', () => {
    expect(describeGrantError(new ApiError(409, 'trùng'), 'device')).toContain('đã có quyền');
  });
  it('409 trùng của user/group giữ thông điệp CA', () => {
    expect(describeGrantError(new ApiError(409, 'Đã có grant'), 'user')).toBe('Đã có grant');
    expect(describeGrantError(new ApiError(409, 'Đã có grant'), 'group')).toBe('Đã có grant');
  });
  it('403 keycloak_forbidden vẫn nêu view-users; lỗi khác giữ thông điệp gốc', () => {
    expect(describeGrantError(new ApiError(403, 'x', undefined, { code: 'keycloak_forbidden' }), 'user')).toContain('view-users');
    expect(describeGrantError(new ApiError(404, 'Không có server'), 'device')).toBe('Không có server');
    expect(describeGrantError(new Error('boom'), 'device')).toBe('boom');
  });
});
