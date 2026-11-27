import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/client';
import { CANCELLED, ELEVATED_NOT_CONFIGURED, runWithReauth } from './reauthFlow';

const reauthErr = (elevated = false) =>
  new ApiError(401, 'cần đăng nhập lại', undefined, { code: 'reauth_required', maxAgeSeconds: 300, elevated: elevated || undefined });

function deps(over: Partial<Parameters<typeof runWithReauth>[1]> = {}) {
  return { elevatedEnabled: true, needsPrompt: vi.fn(async () => false), acquire: vi.fn(async () => true), ...over };
}

describe('runWithReauth', () => {
  it('không cần hỏi => chạy thẳng một lần', async () => {
    const d = deps();
    const op = vi.fn(async () => 'ok');
    expect(await runWithReauth(op, d)).toBe('ok');
    expect(op).toHaveBeenCalledTimes(1);
    expect(d.acquire).not.toHaveBeenCalled();
  });
  it('kiểm tra trước báo cần đăng nhập lại: hỏi rồi mới gửi; hủy => không gửi', async () => {
    const d = deps({ needsPrompt: vi.fn(async () => true) });
    const op = vi.fn(async () => 'ok');
    expect(await runWithReauth(op, d)).toBe('ok');
    expect(d.acquire).toHaveBeenCalledWith(false);
    const d2 = deps({ needsPrompt: vi.fn(async () => true), acquire: vi.fn(async () => false) });
    const op2 = vi.fn(async () => 'ok');
    expect(await runWithReauth(op2, d2)).toBe(CANCELLED);
    expect(op2).not.toHaveBeenCalled();
  });
  it('CA trả reauth_required (kể cả elevated:true): lấy token rồi thử lại ĐÚNG một lần', async () => {
    const d = deps();
    const op = vi.fn().mockRejectedValueOnce(reauthErr(true)).mockResolvedValueOnce('done');
    expect(await runWithReauth(op, d)).toBe('done');
    expect(op).toHaveBeenCalledTimes(2);
    expect(d.acquire).toHaveBeenCalledWith(true, 300);
  });
  it('lần thử lại vẫn bị từ chối => ném lỗi, không lặp vô hạn', async () => {
    const d = deps();
    const op = vi.fn().mockRejectedValue(reauthErr(true));
    await expect(runWithReauth(op, d)).rejects.toMatchObject({ code: 'reauth_required' });
    expect(op).toHaveBeenCalledTimes(2);
    expect(d.acquire).toHaveBeenCalledTimes(1);
  });
  it('hủy ở hộp thoại sau khi CA từ chối => CANCELLED, không thử lại', async () => {
    const d = deps({ acquire: vi.fn(async () => false) });
    const op = vi.fn().mockRejectedValue(reauthErr());
    expect(await runWithReauth(op, d)).toBe(CANCELLED);
    expect(op).toHaveBeenCalledTimes(1);
  });
  it('lỗi khác ném nguyên, không hỏi', async () => {
    const d = deps();
    const op = vi.fn().mockRejectedValue(new ApiError(409, 'trùng'));
    await expect(runWithReauth(op, d)).rejects.toMatchObject({ status: 409 });
    expect(d.acquire).not.toHaveBeenCalled();
  });
  it('401 thường của token nâng quyền (CA từ chối token) => ném lỗi rõ, không hỏi đăng nhập lại, không thử lại', async () => {
    const d = deps();
    const op = vi.fn().mockRejectedValue(new ApiError(401, 'CA từ chối token nâng quyền', undefined, { usedElevatedToken: true }));
    await expect(runWithReauth(op, d)).rejects.toMatchObject({ status: 401, usedElevatedToken: true });
    expect(op).toHaveBeenCalledTimes(1);
    expect(d.acquire).not.toHaveBeenCalled();
  });
  it('CA đòi token nâng quyền mà portal không có client nâng quyền => lỗi cấu hình rõ ràng, không đăng nhập lại', async () => {
    const d = deps({ elevatedEnabled: false });
    const op = vi.fn().mockRejectedValue(reauthErr(true));
    await expect(runWithReauth(op, d)).rejects.toThrow(ELEVATED_NOT_CONFIGURED);
    expect(d.acquire).not.toHaveBeenCalled();
  });
  it('không có client nâng quyền, reauth_required thường => hành vi cũ (hỏi đăng nhập lại)', async () => {
    const d = deps({ elevatedEnabled: false, acquire: vi.fn(async () => false) });
    const op = vi.fn().mockRejectedValue(reauthErr(false));
    expect(await runWithReauth(op, d)).toBe(CANCELLED);
    expect(d.acquire).toHaveBeenCalledTimes(1);
  });
});
