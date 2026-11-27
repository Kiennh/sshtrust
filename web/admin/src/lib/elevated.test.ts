import { afterEach, describe, expect, it, vi } from 'vitest';
import { classifyPopupError, describeElevatedRejection, describeElevateOutcome, ElevatedTokenHolder, isElevatedUsable, sameSubject, toElevatedToken } from './elevated';

const NOW = 1_800_000_000_000; // ms
const sec = NOW / 1000;
const tok = (o: Partial<{ expiresAt: number; authTime: number }> = {}) => ({
  accessToken: 'T',
  expiresAt: sec + 300,
  authTime: sec - 10,
  sub: 'u1',
  ...o,
});

describe('isElevatedUsable', () => {
  it('còn hạn và auth_time mới => dùng được', () => {
    expect(isElevatedUsable(tok(), NOW, 300)).toBe(true);
  });
  it('sắp hết hạn (exp) hoặc thiếu exp => bỏ', () => {
    expect(isElevatedUsable(tok({ expiresAt: sec + 10 }), NOW, 300)).toBe(false);
    expect(isElevatedUsable({ ...tok(), expiresAt: undefined }, NOW, 300)).toBe(false);
  });
  it('auth_time quá cũ theo reauth_max_age_seconds => bỏ, không có hạn thì không kiểm tra', () => {
    expect(isElevatedUsable(tok({ authTime: sec - 400 }), NOW, 300)).toBe(false);
    expect(isElevatedUsable(tok({ authTime: sec - 400 }), NOW, undefined)).toBe(true);
    expect(isElevatedUsable({ ...tok(), authTime: undefined }, NOW, 300)).toBe(false);
  });
  it('không có token', () => expect(isElevatedUsable(null, NOW, 300)).toBe(false));
});

describe('ElevatedTokenHolder', () => {
  it('giữ token tới khi sắp hết hạn rồi bỏ', () => {
    const h = new ElevatedTokenHolder();
    h.set(tok());
    expect(h.get(NOW)).toBe('T');
    expect(h.get(NOW + 100_000)).toBe('T');
    expect(h.get(NOW + 290_000)).toBeNull();
    expect(h.get(NOW)).toBeNull(); // đã bị bỏ
  });
  it('clear xóa token', () => {
    const h = new ElevatedTokenHolder();
    h.set(tok());
    h.clear();
    expect(h.get(NOW)).toBeNull();
  });
});

describe('không lưu token vào storage', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('holder không chạm localStorage/sessionStorage', () => {
    const mk = () => ({ setItem: vi.fn(), getItem: vi.fn(), removeItem: vi.fn(), clear: vi.fn() });
    const ls = mk();
    const ss = mk();
    vi.stubGlobal('localStorage', ls);
    vi.stubGlobal('sessionStorage', ss);
    const h = new ElevatedTokenHolder();
    h.set(tok());
    h.get(NOW);
    h.clear();
    for (const s of [ls, ss]) {
      expect(s.setItem).not.toHaveBeenCalled();
      expect(s.getItem).not.toHaveBeenCalled();
    }
  });
});

describe('sameSubject (fail-closed)', () => {
  it('chỉ đúng khi cả hai sub có và bằng nhau', () => {
    expect(sameSubject('u1', 'u1')).toBe(true);
    expect(sameSubject('u1', 'u2')).toBe(false);
  });
  it('thiếu phiên thường hoặc thiếu sub của token nâng quyền => từ chối', () => {
    expect(sameSubject(undefined, 'u1')).toBe(false);
    expect(sameSubject('u1', undefined)).toBe(false);
    expect(sameSubject(undefined, undefined)).toBe(false);
    expect(sameSubject('', '')).toBe(false);
    expect(sameSubject(null, null)).toBe(false);
    expect(sameSubject(1, 1)).toBe(false);
  });
});

describe('toElevatedToken', () => {
  it('đọc auth_time từ access token và exp/sub từ kết quả đăng nhập', () => {
    const payload = btoa(JSON.stringify({ auth_time: 1234 })).replace(/=+$/, '');
    const t = toElevatedToken({ access_token: `h.${payload}.s`, expires_at: 99, profile: { sub: 'u9' } });
    expect(t).toMatchObject({ authTime: 1234, expiresAt: 99, sub: 'u9' });
  });
});

describe('classifyPopupError / describeElevateOutcome', () => {
  it('phân loại lỗi popup', () => {
    expect(classifyPopupError(new Error('Popup blocked by user'))).toBe('blocked');
    expect(classifyPopupError(new Error('Attempted to navigate on a disposed window'))).toBe('blocked');
    expect(classifyPopupError(new Error('Popup closed by user'))).toBe('cancelled');
    expect(classifyPopupError(new Error('login_required'))).toEqual({ failed: 'login_required' });
  });
  it('thông điệp tiếng Việt', () => {
    expect(describeElevateOutcome('ok')).toBeNull();
    expect(describeElevateOutcome('blocked')).toContain('pop-up');
    expect(describeElevateOutcome('mismatch')).toContain('tài khoản');
    expect(describeElevateOutcome({ failed: 'x' })).toContain('x');
  });
  it('nhãn nút lấy theo nơi gọi, mặc định "Đăng nhập lại"', () => {
    expect(describeElevateOutcome('blocked')).toContain('"Đăng nhập lại"');
    expect(describeElevateOutcome('cancelled', 'Đăng nhập lấy quyền')).toContain('"Đăng nhập lấy quyền"');
    expect(describeElevateOutcome('blocked', 'Đăng nhập lấy quyền')).toContain('"Đăng nhập lấy quyền"');
  });
});

describe('describeElevatedRejection', () => {
  it('"token không hợp lệ" => gợi ý thiếu mapper audience sshtrust-ca, giữ nguyên lỗi của CA', () => {
    const m = describeElevatedRejection('token không hợp lệ');
    expect(m).toContain('token không hợp lệ');
    expect(m).toContain('mapper audience sshtrust-ca');
    expect(m).toContain('đã bị bỏ');
  });
  it('lý do khác => không khẳng định nguyên nhân audience', () => {
    const m = describeElevatedRejection('token hết hạn');
    expect(m).toContain('token hết hạn');
    expect(m).not.toContain('mapper');
  });
  it('CA không gửi thông điệp vẫn có thông báo đủ ý', () => {
    expect(describeElevatedRejection('')).toContain('CA từ chối token nâng quyền.');
  });
});
