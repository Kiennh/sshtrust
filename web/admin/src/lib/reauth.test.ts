import { describe, expect, it, vi } from 'vitest';
import {
  describeKeycloakAccessError,
  formatMaxAge,
  isLoginStale,
  needsReauthNow,
  reauthMessage,
} from './reauth';

const NOW_S = 1_700_000_000;
const NOW_MS = NOW_S * 1000;

describe('isLoginStale', () => {
  it('còn trong hạn => không cần đăng nhập lại', () => {
    expect(isLoginStale(300, NOW_S - 60, NOW_MS)).toBe(false);
  });
  it('quá hạn => cần', () => {
    expect(isLoginStale(300, NOW_S - 301, NOW_MS)).toBe(true);
  });
  it('đệm lệch đồng hồ: báo sớm vài giây trước hạn', () => {
    expect(isLoginStale(300, NOW_S - 296, NOW_MS)).toBe(true); // còn 4s < 5s đệm
    expect(isLoginStale(300, NOW_S - 290, NOW_MS)).toBe(false);
    expect(isLoginStale(300, NOW_S - 299, NOW_MS, 0)).toBe(false);
  });
  it('thiếu auth_time (khi có hạn) => coi như quá hạn', () => {
    expect(isLoginStale(300, undefined, NOW_MS)).toBe(true);
  });
  it('CA không khai hạn (vắng/0/không hợp lệ) => không kiểm tra', () => {
    expect(isLoginStale(undefined, NOW_S - 99999, NOW_MS)).toBe(false);
    expect(isLoginStale(0, undefined, NOW_MS)).toBe(false);
    expect(isLoginStale(Number.NaN, undefined, NOW_MS)).toBe(false);
  });
  it('auth_time ở tương lai (đồng hồ lệch) => chưa quá hạn', () => {
    expect(isLoginStale(300, NOW_S + 120, NOW_MS)).toBe(false);
  });
});

describe('needsReauthNow', () => {
  it('không có hạn thì không đọc token', async () => {
    const get = vi.fn(async () => undefined);
    expect(await needsReauthNow(undefined, get, NOW_MS)).toBe(false);
    expect(get).not.toHaveBeenCalled();
  });
  it('đọc auth_time và so với hạn', async () => {
    expect(await needsReauthNow(300, async () => NOW_S - 10, NOW_MS)).toBe(false);
    expect(await needsReauthNow(300, async () => NOW_S - 1000, NOW_MS)).toBe(true);
    expect(await needsReauthNow(300, async () => undefined, NOW_MS)).toBe(true);
  });
  it('lỗi khi đọc token => để CA quyết định', async () => {
    expect(await needsReauthNow(300, async () => { throw new Error('x'); }, NOW_MS)).toBe(false);
  });
});

describe('thông điệp', () => {
  it('formatMaxAge', () => {
    expect(formatMaxAge(300)).toBe('5 phút');
    expect(formatMaxAge(90)).toBe('2 phút');
    expect(formatMaxAge(45)).toBe('45 giây');
    expect(formatMaxAge(0)).toBe('1 giây');
  });
  it('reauthMessage có lý do riêng cho tạo lại secret của node', () => {
    const m = reauthMessage('node-secret-rotate', 300);
    expect(m).toContain('secret');
    expect(m).toContain('5 phút');
  });
  it('lý do xóa server, rotate secret và host_allow nêu đúng việc thu hồi host certificate', () => {
    expect(reauthMessage('server-delete', 300)).toContain('host certificate');
    expect(reauthMessage('node-secret-rotate', 300)).toContain('thu hồi host certificate');
    for (const p of ['host-allow-add', 'host-allow-remove', 'server-delete'] as const) {
      expect(reauthMessage(p, 300), p).not.toContain('không thu hồi được');
    }
  });
  it('reauthMessage nêu lý do và thời hạn', () => {
    const m = reauthMessage('grant', 300);
    expect(m).toContain('Cấp quyền');
    expect(m).toContain('5 phút gần nhất');
    expect(reauthMessage(undefined, undefined)).toContain('thời gian gần đây');
  });
  it('describeKeycloakAccessError nêu đúng quyền theo ngữ cảnh', () => {
    const dir = describeKeycloakAccessError('keycloak_forbidden', 'chi tiết', 'directory');
    expect(dir).toContain('view-users');
    expect(dir).toContain('realm-management');
    expect(dir).toContain('chi tiết');
    expect(describeKeycloakAccessError('keycloak_forbidden', 'x', 'clients')).toContain('manage-clients');
    expect(describeKeycloakAccessError('auth_time_missing', 'x', 'clients')).toContain('auth_time');
    expect(describeKeycloakAccessError('khác', 'x', 'clients')).toBeNull();
    expect(describeKeycloakAccessError(undefined, 'x', 'clients')).toBeNull();
  });
});
