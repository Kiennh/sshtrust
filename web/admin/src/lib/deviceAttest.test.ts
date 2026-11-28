import { describe, expect, it, vi } from 'vitest';
import { ApiError, createApi } from '../api/client';
import type { Device } from '../api/types';
import {
  adminAttestationInEffect,
  attestActions,
  canAttest,
  canUnattest,
  describeAttestError,
  keyAssurance,
  NOTE_MAX,
  selfAttestReason,
  submitAttest,
  validateAttestNote,
} from './deviceAttest';
import { runWithReauth } from './reauthFlow';

const dev = (over: Partial<Device> = {}): Device => ({
  id: 'd1',
  name: 'MacBook',
  platform: 'macos',
  key_protection: 'secure_enclave',
  attested: false,
  status: 'active',
  created_at: '2026-11-01T00:00:00Z',
  owner_username: 'an',
  ...over,
});
const adminDev = dev({ attested: true, attestation_method: 'admin', attested_by: 'sub-admin-1', attested_at: '2026-11-02T00:00:00Z', attestation_note: 'đã xem máy' });
const platformDev = dev({ attested: true, attestation_method: 'platform' });
const softDev = dev({ key_protection: 'software' });

describe('keyAssurance', () => {
  it('bốn trạng thái khác nhau', () => {
    expect(keyAssurance(softDev)).toBe('software');
    expect(keyAssurance(dev())).toBe('declared');
    expect(keyAssurance(dev({ attestation_method: 'none' }))).toBe('declared');
    expect(keyAssurance(platformDev)).toBe('platform');
    expect(keyAssurance(adminDev)).toBe('admin');
  });
  it('khóa phần mềm luôn là software dù attested', () => {
    expect(keyAssurance(dev({ key_protection: 'software', attested: true, attestation_method: 'platform' }))).toBe('software');
  });
  it('CA cũ không trả attestation_method: attested=true => platform, false => declared', () => {
    expect(keyAssurance(dev({ attested: true }))).toBe('platform');
    expect(keyAssurance(dev({ attested: false }))).toBe('declared');
  });
});

describe('canAttest / canUnattest', () => {
  const on = { admin_attestation: true };
  it('hiện khi cờ bật, active, khai phần cứng chưa xác nhận (hoặc đã xác nhận thủ công: xác nhận lại)', () => {
    expect(canAttest(dev(), on)).toBe(true);
    expect(canAttest(adminDev, on)).toBe(true);
  });
  it('ẩn khi cờ tắt, vắng (CA cũ) hoặc features chưa tải', () => {
    expect(canAttest(dev(), { admin_attestation: false })).toBe(false);
    expect(canAttest(dev(), {})).toBe(false);
    expect(canAttest(dev(), null)).toBe(false);
    expect(canAttest(dev(), undefined)).toBe(false);
  });
  it('ẩn với khóa phần mềm, thiết bị platform, thiết bị không active', () => {
    expect(canAttest(softDev, on)).toBe(false);
    expect(canAttest(platformDev, on)).toBe(false);
    expect(canAttest(dev({ status: 'pending' }), on)).toBe(false);
    expect(canAttest(dev({ status: 'revoked' }), on)).toBe(false);
  });
  it('gỡ xác nhận chỉ cho thiết bị admin (không phụ thuộc cờ)', () => {
    expect(canUnattest(adminDev)).toBe(true);
    expect(canUnattest(platformDev)).toBe(false);
    expect(canUnattest(dev())).toBe(false);
    expect(canUnattest(softDev)).toBe(false);
  });
});

describe('selfAttestReason', () => {
  it('thiết bị của chính mình => có lý do (không phân biệt hoa thường/khoảng trắng)', () => {
    expect(selfAttestReason(dev({ owner_username: 'Kien' }), 'kien ')).toContain('chính bạn');
  });
  it('thiết bị người khác hoặc thiếu thông tin => null (CA vẫn quyết định)', () => {
    expect(selfAttestReason(dev({ owner_username: 'an' }), 'kien')).toBeNull();
    expect(selfAttestReason(dev({ owner_username: undefined }), 'kien')).toBeNull();
    expect(selfAttestReason(dev({ owner_username: 'an' }), '')).toBeNull();
  });
});

describe('validateAttestNote', () => {
  it('hợp lệ: trả bản đã cắt khoảng trắng', () => {
    expect(validateAttestNote('   đã xem trực tiếp máy  ')).toEqual({ note: 'đã xem trực tiếp máy', error: null });
  });
  it('quá ngắn (tính sau khi cắt, theo điểm mã Unicode)', () => {
    expect(validateAttestNote('ngắn').error).toContain('quá ngắn');
    expect(validateAttestNote('   123456789   ').error).toContain('quá ngắn'); // 9 ký tự
    expect(validateAttestNote('1234567890').error).toBeNull(); // đúng 10
    expect(validateAttestNote('😀'.repeat(9)).error).toContain('quá ngắn'); // 9 điểm mã, không phải 18 đơn vị UTF-16
    expect(validateAttestNote('é'.repeat(10)).error).toBeNull(); // chữ cái Unicode tính
  });
  it('cần tối thiểu 10 chữ cái/chữ số: ký hiệu, dấu câu, emoji, ký tự lấp đầy, dấu kết hợp không tính', () => {
    for (const filler of ['😀'.repeat(10), '-'.repeat(12), '!? '.repeat(6), '\u2800'.repeat(12), '\u3164'.repeat(12), '\u115F\u1160'.repeat(6), '\u0301'.repeat(12)]) {
      expect(validateAttestNote(filler).error, JSON.stringify(filler)).toContain('chữ cái hoặc chữ số');
    }
    expect(validateAttestNote('abc 123 xyz ---- !!!').error).toContain('chữ cái hoặc chữ số'); // chỉ 9
    expect(validateAttestNote('abc 123 xyzw ---- !!!').error).toBeNull(); // 10
  });
  it('rỗng', () => {
    expect(validateAttestNote('    ').error).toContain('bắt buộc');
  });
  it('quá dài', () => {
    expect(validateAttestNote('a'.repeat(NOTE_MAX)).error).toBeNull();
    expect(validateAttestNote('a'.repeat(NOTE_MAX + 1)).error).toContain('quá dài');
  });
  it('nhiều dòng, tab, ký tự điều khiển, zero-width, bidi bị chặn', () => {
    for (const bad of ['dòng một hợp lệ\ndòng hai', 'có\ttab ở giữa nội dung', 'chứa\u0000null byte', 'zero​width space', 'bidi‮override ký tự']) {
      expect(validateAttestNote(bad).error, JSON.stringify(bad)).toContain('một dòng');
    }
  });
  it('xuống dòng ở hai đầu bị cắt như khoảng trắng (khớp CA)', () => {
    expect(validateAttestNote('\nđã xem trực tiếp máy\n').error).toBeNull();
  });
});

describe('submitAttest', () => {
  it('ghi chú sai => không gọi API', async () => {
    const attestDevice = vi.fn();
    await expect(submitAttest({ attestDevice }, 'd1', 'ngắn')).rejects.toThrow('quá ngắn');
    expect(attestDevice).not.toHaveBeenCalled();
  });
  it('gửi bản đã cắt đúng thiết bị', async () => {
    const attestDevice = vi.fn(async () => adminDev);
    await submitAttest({ attestDevice }, 'd1', '  đã xem trực tiếp máy  ');
    expect(attestDevice).toHaveBeenCalledWith('d1', 'đã xem trực tiếp máy');
  });
});

describe('describeAttestError: từng mã lỗi', () => {
  const err = (status: number, code?: string, message = 'từ CA') => new ApiError(status, message, undefined, { code });
  it('mỗi mã có thông điệp tiếng Việt riêng, khác nhau', () => {
    const cases: [number, string, RegExp][] = [
      [403, 'admin_attestation_disabled', /tắt xác nhận phần cứng thủ công/],
      [403, 'self_attest', /thiết bị của chính mình/],
      [409, 'device_not_active', /không ở trạng thái hoạt động/],
      [409, 'software_key', /khóa phần mềm/],
      [409, 'platform_attested', /attestation thật/],
      [409, 'not_admin_attested', /không còn ở trạng thái xác nhận thủ công/],
    ];
    const seen = new Set<string>();
    for (const [status, code, re] of cases) {
      const m = describeAttestError(err(status, code));
      expect(m, code).toMatch(re);
      seen.add(m!);
    }
    expect(seen.size).toBe(cases.length);
  });
  it('400 nêu lý do của CA; 404 báo không thấy; lỗi khác => null (dùng thông điệp chuẩn)', () => {
    expect(describeAttestError(err(400, undefined, 'ghi chú phải từ 10 ký tự'))).toContain('ghi chú phải từ 10 ký tự');
    expect(describeAttestError(err(404))).toContain('Không tìm thấy thiết bị');
    expect(describeAttestError(err(500))).toBeNull();
    expect(describeAttestError(err(403))).toBeNull(); // 403 thường: thông điệp chuẩn "không đủ quyền"
    expect(describeAttestError(new Error('x'))).toBeNull();
  });
});

// ---- đi qua createApi + runWithReauth với fetch giả: đúng endpoint, đúng body, đúng cách xử lý lỗi ----
type Call = { url: string; init: RequestInit };
function setup(handler: (c: Call, n: number) => Response, elevatedToken: string | null = null) {
  const calls: Call[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const c = { url, init };
    calls.push(c);
    return handler(c, calls.length);
  }) as unknown as typeof fetch;
  const api = createApi({ baseUrl: 'http://ca.test', getToken: () => 'normal', getElevatedToken: () => elevatedToken, fetchImpl });
  return { api, calls };
}
const jsonRes = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const header = (c: Call, k: string) => (c.init.headers as Record<string, string>)[k];

describe('API xác nhận phần cứng', () => {
  it('POST /v1/admin/devices/{id}/attest với body {note} đúng, dùng token nâng quyền', async () => {
    const { api, calls } = setup(() => jsonRes(adminDev), 'elevated');
    const d = await submitAttest(api, 'a/b', '  đã xem trực tiếp máy  ');
    expect(d.attestation_method).toBe('admin');
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/devices/a%2Fb/attest');
    expect(calls[0]!.init.method).toBe('POST');
    expect(JSON.parse(calls[0]!.init.body as string)).toEqual({ note: 'đã xem trực tiếp máy' });
    expect(header(calls[0]!, 'Authorization')).toBe('Bearer elevated');
  });
  it('DELETE /v1/admin/devices/{id}/attest không body, dùng token thường', async () => {
    const { api, calls } = setup(() => jsonRes(dev()), 'elevated');
    await api.unattestDevice('d1');
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/devices/d1/attest');
    expect(calls[0]!.init.method).toBe('DELETE');
    expect(calls[0]!.init.body).toBeUndefined();
    expect(header(calls[0]!, 'Authorization')).toBe('Bearer normal');
  });
  it('401 reauth_required: lấy token rồi thử lại đúng một lần, cùng body', async () => {
    const { api, calls } = setup((_c, n) =>
      n === 1 ? jsonRes({ error: 'cần đăng nhập lại', code: 'reauth_required', max_age_seconds: 300, elevated: true }, 401) : jsonRes(adminDev),
    );
    const acquire = vi.fn(async () => true);
    const r = await runWithReauth(() => submitAttest(api, 'd1', 'đã xem trực tiếp máy'), { elevatedEnabled: true, needsPrompt: async () => false, acquire });
    expect(r).toMatchObject({ attestation_method: 'admin' });
    expect(acquire).toHaveBeenCalledWith(true, 300);
    expect(calls).toHaveLength(2);
    expect(calls[1]!.init.body).toBe(calls[0]!.init.body);
  });
  it('reauth_required lần hai vẫn bị từ chối => lỗi, không lặp', async () => {
    const { api, calls } = setup(() => jsonRes({ error: 'x', code: 'reauth_required', max_age_seconds: 300 }, 401));
    await expect(
      runWithReauth(() => submitAttest(api, 'd1', 'đã xem trực tiếp máy'), { elevatedEnabled: true, needsPrompt: async () => false, acquire: async () => true }),
    ).rejects.toMatchObject({ code: 'reauth_required' });
    expect(calls).toHaveLength(2);
  });
  it('mã lỗi của CA tới được describeAttestError qua ApiError thật (403 không bị thay bằng "không đủ quyền")', async () => {
    const cases: [number, string, RegExp][] = [
      [403, 'admin_attestation_disabled', /tắt xác nhận/],
      [403, 'self_attest', /chính mình/],
      [409, 'device_not_active', /không ở trạng thái hoạt động/],
      [409, 'software_key', /khóa phần mềm/],
      [409, 'platform_attested', /attestation thật/],
    ];
    for (const [status, code, re] of cases) {
      const { api } = setup(() => jsonRes({ error: 'tiếng Việt của CA', code }, status));
      const e = await submitAttest(api, 'd1', 'đã xem trực tiếp máy').catch((x: unknown) => x);
      expect(e).toBeInstanceOf(ApiError);
      expect(describeAttestError(e), code).toMatch(re);
    }
    const { api } = setup(() => jsonRes({ error: 'x', code: 'not_admin_attested' }, 409));
    expect(describeAttestError(await api.unattestDevice('d1').catch((x: unknown) => x))).toMatch(/không còn ở trạng thái xác nhận thủ công/);
  });
});

describe('attestActions (quyết định hiển thị nút)', () => {
  const on = { admin_attestation: true };
  it('thiết bị người khác: nút xác nhận bấm được', () => {
    expect(attestActions(dev(), on, 'kien')).toEqual({ showAttest: true, attestDisabledReason: null, showUnattest: false });
  });
  it('thiết bị của chính mình: nút hiện nhưng vô hiệu kèm lý do', () => {
    const a = attestActions(dev({ owner_username: 'kien' }), on, 'kien');
    expect(a.showAttest).toBe(true);
    expect(a.attestDisabledReason).toContain('chính bạn');
  });
  it('cờ tắt: ẩn nút xác nhận nhưng thiết bị admin vẫn gỡ được', () => {
    expect(attestActions(adminDev, { admin_attestation: false }, 'kien')).toEqual({ showAttest: false, attestDisabledReason: null, showUnattest: true });
  });
  it('thiết bị phần mềm/platform: không có nút nào', () => {
    expect(attestActions(softDev, on, 'kien')).toEqual({ showAttest: false, attestDisabledReason: null, showUnattest: false });
    expect(attestActions(platformDev, on, 'kien')).toEqual({ showAttest: false, attestDisabledReason: null, showUnattest: false });
  });
});

describe('adminAttestationInEffect', () => {
  it('cờ tắt hoặc attested=false => không có hiệu lực; còn lại tin attested', () => {
    expect(adminAttestationInEffect({ attested: true }, true)).toBe(true);
    expect(adminAttestationInEffect({ attested: true }, undefined)).toBe(true);
    expect(adminAttestationInEffect({ attested: true }, false)).toBe(false);
    expect(adminAttestationInEffect({ attested: false }, true)).toBe(false);
    expect(adminAttestationInEffect({ attested: false }, undefined)).toBe(false);
  });
});
