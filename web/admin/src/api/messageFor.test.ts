import { describe, expect, it } from 'vitest';
import i18n, { changeLanguage } from '../i18n';
import { KNOWN_ERROR_CODES } from './errorCodes';
import { messageFor, paramsForCode } from './client';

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

// everyone_sensitive: CA gửi account (luôn) và server (khi là lỗi prod/policy.sensitive); principal ghép đúng server:account.
describe('everyone_sensitive: principal trong thông điệp', () => {
  it('có server: ghép server:account như CA', () => {
    const msg = messageFor(400, { code: 'everyone_sensitive', params: { server: 'web-prod', account: 'deploy' } });
    expect(msg).toContain('web-prod:deploy');
    expect(msg).not.toContain('{{');
  });

  it('chỉ có account (root): hiện account, không bỏ trống', () => {
    const msg = messageFor(400, { code: 'everyone_sensitive', params: { account: 'root' } });
    expect(msg).toContain('root');
    expect(msg).not.toContain('{{');
    expect(msg).not.toContain('principal :');
  });

  it('CA cũ không gửi params: vẫn có câu hợp lệ', () => {
    const msg = messageFor(400, { code: 'everyone_sensitive' });
    expect(msg).toContain(i18n.t('common.unknownPrincipal'));
    expect(msg).not.toContain('{{');
  });

  it('paramsForCode chỉ đổi everyone_sensitive', () => {
    expect(paramsForCode('everyone_sensitive', { account: 'root' }).principal).toBe('root');
    expect(paramsForCode('policy_denied', { account: 'root' })).toEqual({ account: 'root' });
  });

  it('tiếng Anh cũng ghép principal và nêu đủ các loại nhạy cảm', async () => {
    await changeLanguage('en');
    try {
      const msg = messageFor(400, { code: 'everyone_sensitive', params: { server: 'web-prod', account: 'deploy' } });
      expect(msg).toContain('web-prod:deploy');
      expect(msg).toContain('prod servers');
      expect(msg).toContain('root');
      expect(msg).toContain('policy.sensitive');
    } finally {
      await changeLanguage('vi');
    }
  });
});

// Tham số thiếu (CA không gửi): không được để lộ placeholder `{{...}}` ở bất kỳ mã đã biết nào, vi và en.
describe('messageFor: không lộ placeholder khi thiếu params', () => {
  for (const lang of ['vi', 'en'] as const) {
    it.each(KNOWN_ERROR_CODES)(`${lang}: mã %s với params rỗng`, async (code) => {
      await changeLanguage(lang);
      try {
        const msg = messageFor(400, { code, params: {} });
        expect(msg).not.toContain('{{');
        expect(msg).not.toContain('}}');
        expect(msg.trim().length).toBeGreaterThan(0);
      } finally {
        await changeLanguage('vi');
      }
    });
  }

  it('thiếu name: hiện từ trung tính, không hiện placeholder', () => {
    expect(messageFor(409, { code: 'server_exists' })).toContain(i18n.t('common.unknownValue'));
  });
});
