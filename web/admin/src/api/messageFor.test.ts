import { describe, expect, it } from 'vitest';
import i18n from '../i18n';
import { messageFor } from './client';

// Thứ tự ưu tiên của messageFor: reauth/keycloak đặc biệt => errors.<code> (mã đã biết) => error (mã lạ) => theo status.
describe('messageFor (client.ts)', () => {
  it('403 với mã cụ thể: hiện thông điệp của mã, không hiện chẩn đoán error', () => {
    const msg = messageFor(403, { error: 'chẩn đoán kỹ thuật', code: 'device_not_active', params: { status: 'pending' } });
    expect(msg).toBe(i18n.t('errors.device_not_active', { status: 'pending' }));
    expect(msg).not.toBe('chẩn đoán kỹ thuật');
  });

  it('mã không nằm trong enum openapi: dùng error đã sanitize, không dùng mã để tra catalog', () => {
    expect(messageFor(400, { error: 'Chẩn đoán mới', code: 'brand_new_code' })).toBe('Chẩn đoán mới');
  });

  it('mã chỉ có trong catalog nội bộ (không có trong enum) không được tra cứu', () => {
    // errors.fallback không phải mã CA: không được dùng làm khóa dịch.
    expect(messageFor(500, { code: 'fallback' })).toBe(i18n.t('common.caError', { status: 500 }));
  });

  it('không có code (CA cũ): 401/403/404 theo status, có error thì dùng error', () => {
    expect(messageFor(401, { error: 'không rõ' })).toBe(i18n.t('errors.unauthorized'));
    expect(messageFor(401, null)).toBe(i18n.t('errors.unauthorized'));
    expect(messageFor(403, null)).toBe(i18n.t('errors.forbidden'));
    expect(messageFor(404, null)).toBe(i18n.t('common.notFound'));
    expect(messageFor(409, {})).toBe(i18n.t('common.duplicate'));
    expect(messageFor(502, null)).toBe(i18n.t('common.caError', { status: 502 }));
  });

  it('401 reauth_required: thông điệp đăng nhập lại; 403 reauth_required không đổi nghĩa', () => {
    expect(messageFor(401, { code: 'reauth_required' })).toBe(i18n.t('errors.reauth_required'));
    expect(messageFor(403, { code: 'reauth_required', error: 'x' })).toBe(i18n.t('errors.forbidden'));
  });

  it('403 keycloak_*: giữ chẩn đoán error của CA (có quyền cần thiết), không có thì dùng thông điệp 403', () => {
    expect(messageFor(403, { code: 'keycloak_forbidden', error: 'cần role manage-clients' })).toBe('cần role manage-clients');
    expect(messageFor(403, { code: 'keycloak_forbidden' })).toBe(i18n.t('errors.forbidden'));
  });

  it('tham số lạ bị loại bỏ trước khi nội suy (không ghi đè tham số đặc biệt của i18next)', () => {
    const msg = messageFor(409, { code: 'server_exists', params: { name: 'web-1', count: '999', lng: 'en' } });
    expect(msg).toContain('web-1');
    expect(msg).not.toContain('999');
  });
});
