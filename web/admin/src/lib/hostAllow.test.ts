import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import type { HostAllowEntry } from '../api/types';
import {
  adminQuota,
  canRemoveEntry,
  describeAddError,
  describeAffected,
  describeRemoveError,
  entryKey,
  hostAllowActive,
  isHostAllowServerError,
  literalLabels,
  normalizePatternInput,
  removeNote,
  validateHostAllowPattern,
} from './hostAllow';

describe('validateHostAllowPattern', () => {
  it('chấp nhận tên chính xác, một nhãn, IP và glob đủ nhãn cố định', () => {
    for (const p of ['ads3', 'web-1.prod.evg.internal', '10.0.0.5', '*.prod.evg.internal', 'web-?.prod.evg.internal', '2001:db8::1']) {
      expect(validateHostAllowPattern(p), p).toBeNull();
    }
  });
  it('chuẩn hóa khoảng trắng hai đầu và chữ hoa trước khi kiểm', () => {
    expect(normalizePatternInput('  *.Prod.EVG.internal ')).toBe('*.prod.evg.internal');
    expect(validateHostAllowPattern('  *.Prod.EVG.internal ')).toBeNull();
  });
  it('rỗng hoặc chỉ khoảng trắng', () => {
    expect(validateHostAllowPattern('')).toMatch(/Nhập/);
    expect(validateHostAllowPattern('   ')).toMatch(/Nhập/);
  });
  it('ký tự ngoài tập cho phép (khoảng trắng giữa, ! ^ / dấu hai chấm trong glob)', () => {
    for (const p of ['a b.evg.internal', 'a!.evg.internal', '*.a^b.internal', 'a/b.evg', '*.a:b.internal', 'a_b.evg.internal', 'sshtrust.evg.néw']) {
      expect(validateHostAllowPattern(p), p).toMatch(/Chỉ dùng/);
    }
  });
  it('từ chối [ ] \\ (CA chỉ nhận * và ? làm ký tự đại diện)', () => {
    for (const p of ['web-[12].evg.internal', 'a[.]b.evg.internal', 'db].prod.evg.internal', 'db[12].prod.evg.internal', '[ab].evg', 'a\\b.evg.internal', '*.a\\b.internal']) {
      expect(validateHostAllowPattern(p), p).toMatch(/Không dùng \[ \] hoặc \\/);
    }
  });
  it('glob quá rộng: cần ít nhất 2 nhãn cố định', () => {
    for (const p of ['*', '*.internal', '*.*.internal', '*.*', 'web-*.internal']) {
      expect(validateHostAllowPattern(p), p).toMatch(/quá rộng/);
    }
    expect(validateHostAllowPattern('*.evg.internal')).toBeNull(); // đủ 2 nhãn (CA chỉ cảnh báo "rộng")
  });
  it('quá dài', () => {
    expect(validateHostAllowPattern('a.'.repeat(130) + 'b')).toMatch(/253/);
  });
});

describe('literalLabels', () => {
  it('đếm nhãn không có ký tự glob', () => {
    expect(literalLabels('*.prod.evg.internal')).toBe(3);
    expect(literalLabels('web-?.evg.internal')).toBe(2);
    expect(literalLabels('*.*')).toBe(0);
    expect(literalLabels('ads3')).toBe(1);
  });
});

describe('hostAllowActive', () => {
  it('khác rỗng => bật; vắng/rỗng/null => tắt', () => {
    expect(hostAllowActive({ host_allow: ['a.b'] })).toBe(true);
    expect(hostAllowActive({ host_allow: [] })).toBe(false);
    expect(hostAllowActive({})).toBe(false);
    expect(hostAllowActive(null)).toBe(false);
  });
});

describe('dòng của bảng', () => {
  const base = { pattern: 'a.b', servers: 0, affected_if_removed: [] } satisfies Partial<HostAllowEntry>;
  it('cùng mẫu ở hai nguồn có khóa khác nhau; chỉ nguồn admin gỡ được', () => {
    expect(entryKey({ ...base, source: 'config' })).not.toBe(entryKey({ ...base, source: 'admin' }));
    expect(canRemoveEntry({ source: 'admin' })).toBe(true);
    expect(canRemoveEntry({ source: 'config' })).toBe(false);
  });
  it('adminQuota', () => {
    expect(adminQuota(3, 200)).toBe('3/200');
  });
});

describe('removeNote', () => {
  it('gỡ mẫu không thu hồi cert: không được nói host certificate "không thu hồi được" một cách chung chung', () => {
    expect(removeNote()).not.toContain('không thu hồi được');
    expect(removeNote()).toContain('không host certificate nào bị thu hồi');
    expect(removeNote()).toMatch(/ngăn cấp mới/);
  });
});

describe('describeAffected', () => {
  it('không server / có server, thì tương lai và quá khứ', () => {
    expect(describeAffected([], 'future')).toMatch(/Không server nào/);
    expect(describeAffected([], 'past')).toBe('Không server nào bị ảnh hưởng.');
    const two = [
      { id: '1', name: 'web-1', hostname: 'web-1.evg.internal' },
      { id: '2', name: 'web-2', hostname: 'web-2.evg.internal' },
    ];
    expect(describeAffected(two, 'future')).toMatch(/^2 server sẽ không còn/);
    expect(describeAffected(two, 'past')).toMatch(/^2 server không còn/);
  });
});

describe('ánh xạ lỗi', () => {
  const err = (status: number, message: string, extra: ConstructorParameters<typeof ApiError>[3] = {}, retryAfter?: number) =>
    new ApiError(status, message, retryAfter, extra);

  it('thêm: 409 host_allow_exists giữ thông điệp CA và đánh dấu tải lại', () => {
    expect(describeAddError(err(409, 'mẫu x đã có', { code: 'host_allow_exists' }))).toEqual({ message: 'mẫu x đã có', stale: true });
  });
  it('thêm: 409 host_allow_limit gợi ý gỡ bớt', () => {
    const r = describeAddError(err(409, 'đã có 200 mẫu', { code: 'host_allow_limit' }));
    expect(r.message).toContain('đã có 200 mẫu');
    expect(r.message).toMatch(/Gỡ bớt/);
    expect(r.stale).toBe(false);
  });
  it('thêm: 429 nêu Retry-After; thiếu Retry-After vẫn có thông điệp', () => {
    expect(describeAddError(err(429, 'x', {}, 30)).message).toContain('30 giây');
    expect(describeAddError(err(429, 'x')).message).toMatch(/Thử lại sau/);
  });
  it('thêm: 400 và lỗi khác => null (dùng nguyên thông điệp tiếng Việt của CA)', () => {
    expect(describeAddError(err(400, 'mẫu quá rộng'))).toEqual({ message: null, stale: false });
    expect(describeAddError(new Error('x'))).toEqual({ message: null, stale: false });
  });
  it('gỡ: 409 config_managed giải thích, 404 tải lại, 429 có Retry-After', () => {
    const c = describeRemoveError(err(409, 'x', { code: 'config_managed' }));
    expect(c.message).toMatch(/cấu hình CA/);
    expect(c.message).toMatch(/khởi động lại/);
    expect(c.stale).toBe(false);
    expect(describeRemoveError(err(404, 'không tìm thấy'))).toMatchObject({ stale: true });
    expect(describeRemoveError(err(429, 'x', {}, 7)).message).toContain('7 giây');
    expect(describeRemoveError(err(500, 'boom'))).toEqual({ message: null, stale: false });
  });
  it('isHostAllowServerError: chỉ 400 nhắc policy.host_allow', () => {
    expect(isHostAllowServerError(err(400, 'hostname x nằm ngoài policy.host_allow của CA'))).toBe(true);
    expect(isHostAllowServerError(err(400, 'hostname không hợp lệ'))).toBe(false);
    expect(isHostAllowServerError(err(409, 'hostname trùng host_allow'))).toBe(false);
    expect(isHostAllowServerError(new Error('host_allow'))).toBe(false);
  });
});
