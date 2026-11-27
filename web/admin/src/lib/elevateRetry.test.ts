import { describe, expect, it, vi } from 'vitest';
import type { ElevateOutcome } from './elevated';
import { ELEVATE_BUTTON_LABEL, elevateThenRetry } from './elevateRetry';

describe('elevateThenRetry', () => {
  it('đăng nhập thành công => chạy lại thao tác đúng một lần, không có thông báo lỗi', async () => {
    const retry = vi.fn();
    const elevate = vi.fn(async (): Promise<ElevateOutcome> => 'ok');
    expect(await elevateThenRetry(elevate, retry)).toBeNull();
    expect(elevate).toHaveBeenCalledOnce();
    expect(retry).toHaveBeenCalledOnce();
  });
  it('đợi thao tác chạy lại xong (promise)', async () => {
    const order: string[] = [];
    await elevateThenRetry(
      async () => 'ok',
      async () => {
        await Promise.resolve();
        order.push('retry');
      },
    );
    order.push('after');
    expect(order).toEqual(['retry', 'after']);
  });
  it.each<[ElevateOutcome, string]>([
    ['blocked', 'pop-up'],
    ['cancelled', 'đóng'],
    ['mismatch', 'tài khoản'],
    ['unavailable', 'VITE_OIDC_ELEVATED_CLIENT_ID'],
    [{ failed: 'login_required' }, 'login_required'],
  ])('popup %j => thông báo tiếng Việt và KHÔNG chạy lại', async (outcome, contains) => {
    const retry = vi.fn();
    const msg = await elevateThenRetry(async () => outcome, retry);
    expect(msg).toContain(contains);
    expect(retry).not.toHaveBeenCalled();
  });
  it('thông báo nhắc đúng nhãn nút "Đăng nhập lấy quyền"', async () => {
    expect(await elevateThenRetry(async () => 'blocked', vi.fn())).toContain(`"${ELEVATE_BUTTON_LABEL}"`);
    expect(await elevateThenRetry(async () => 'cancelled', vi.fn())).toContain(`"${ELEVATE_BUTTON_LABEL}"`);
  });
});
