import { describe, expect, it, vi } from 'vitest';
import { ApiError, createApi } from '../api/client';
import { deleteConfirmText, describeDeleteError, selfDeleteReason } from './deviceDelete';
import { runWithReauth } from './reauthFlow';

describe('selfDeleteReason', () => {
  it('thiết bị của chính mình => có lý do (không phân biệt hoa thường/khoảng trắng)', () => {
    expect(selfDeleteReason({ owner_username: 'Kien' }, ' kien')).toContain('chính bạn');
  });
  it('thiết bị người khác hoặc thiếu thông tin => null', () => {
    expect(selfDeleteReason({ owner_username: 'an' }, 'kien')).toBeNull();
    expect(selfDeleteReason({ owner_username: undefined }, 'kien')).toBeNull();
    expect(selfDeleteReason({ owner_username: 'an' }, '')).toBeNull();
  });
});

describe('deleteConfirmText', () => {
  it('là đúng tên thiết bị', () => {
    expect(deleteConfirmText({ name: 'MacBook của An' })).toBe('MacBook của An');
  });
});

describe('describeDeleteError', () => {
  it('self_delete => thông điệp riêng, không làm cũ danh sách', () => {
    const r = describeDeleteError(new ApiError(403, 'x', undefined, { code: 'self_delete' }));
    expect(r.message).toContain('chính mình');
    expect(r.stale).toBe(false);
  });
  it('404 => báo đã xoá và đánh dấu danh sách cũ', () => {
    const r = describeDeleteError(new ApiError(404, 'not found'));
    expect(r.message).toContain('Không tìm thấy');
    expect(r.stale).toBe(true);
  });
  it('lỗi khác => null (thông điệp chuẩn)', () => {
    expect(describeDeleteError(new ApiError(500, 'boom')).message).toBeNull();
    expect(describeDeleteError(new Error('x')).message).toBeNull();
  });
});

type Call = { url: string; init: RequestInit };
function setup(handler: (n: number) => Response) {
  const calls: Call[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return handler(calls.length);
  }) as unknown as typeof fetch;
  const api = createApi({ baseUrl: 'http://ca.test', getToken: () => 'normal', getElevatedToken: () => 'elevated', fetchImpl });
  return { api, calls };
}
const jsonRes = (body: unknown, status: number) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const header = (c: Call, k: string) => (c.init.headers as Record<string, string>)[k];

describe('API xoá hẳn thiết bị', () => {
  it('DELETE /v1/admin/devices/{id}, mã hoá id, không body, dùng token nâng quyền, 204 không lỗi', async () => {
    const { api, calls } = setup(() => new Response(null, { status: 204 }));
    await api.deleteDevice('a/b');
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/devices/a%2Fb');
    expect(calls[0]!.init.method).toBe('DELETE');
    expect(calls[0]!.init.body).toBeUndefined();
    expect(header(calls[0]!, 'Authorization')).toBe('Bearer elevated');
  });
  it('401 reauth_required: lấy token rồi thử lại đúng một lần', async () => {
    const { api, calls } = setup((n) =>
      n === 1 ? jsonRes({ error: 'cần đăng nhập lại', code: 'reauth_required', max_age_seconds: 300, elevated: true }, 401) : new Response(null, { status: 204 }),
    );
    const acquire = vi.fn(async () => true);
    const r = await runWithReauth(() => api.deleteDevice('d1'), { elevatedEnabled: true, needsPrompt: async () => false, acquire });
    expect(r).toBeUndefined();
    expect(acquire).toHaveBeenCalledWith(true, 300);
    expect(calls).toHaveLength(2);
  });
  it('403 self_delete mang code => thông điệp riêng', async () => {
    const { api } = setup(() => jsonRes({ error: 'own device', code: 'self_delete' }, 403));
    const e = await api.deleteDevice('d1').catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(describeDeleteError(e).message).toContain('chính mình');
  });
  it('404 => làm mới danh sách', async () => {
    const { api } = setup(() => jsonRes({ error: 'not found' }, 404));
    const e = await api.deleteDevice('d1').catch((x: unknown) => x);
    expect(describeDeleteError(e).stale).toBe(true);
  });
});
