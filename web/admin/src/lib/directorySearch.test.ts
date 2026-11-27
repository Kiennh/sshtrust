import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/client';
import type { DirectoryUser } from '../api/types';
import {
  DIRECTORY_HINTS,
  PICK_USER_ERROR,
  checkDirectoryQuery,
  createDirectorySearch,
  directoryErrorMessage,
  moveActive,
  resolveSubject,
  utf8Length,
  type DirectoryState,
} from './directorySearch';

describe('checkDirectoryQuery', () => {
  it('trim rồi yêu cầu 2..64 byte', () => {
    expect(checkDirectoryQuery('  ki  ')).toEqual({ ok: true, q: 'ki' });
    expect(checkDirectoryQuery('k')).toEqual({ ok: false, reason: 'short' });
    expect(checkDirectoryQuery('   k  ')).toEqual({ ok: false, reason: 'short' });
    expect(checkDirectoryQuery('a'.repeat(64)).ok).toBe(true);
    expect(checkDirectoryQuery('a'.repeat(65))).toEqual({ ok: false, reason: 'long' });
  });
  it('từ chối * " % \\ và ký tự điều khiển (reason chars)', () => {
    for (const bad of ['ki*', 'k"i', 'k%i', 'k\\i', 'k\ni', 'ki\u0000x', 'ki\u007f', 'ki\u0085x', 'ki\tx']) {
      expect(checkDirectoryQuery(bad), JSON.stringify(bad)).toEqual({ ok: false, reason: 'chars' });
    }
  });
  it('từ chối ký tự định dạng ẩn Cf: zero-width, bidi, BOM, isolate', () => {
    for (const cp of ['\u200b', '\u200d', '\u202e', '\ufeff', '\u2066', '\u00ad']) {
      expect(checkDirectoryQuery(`ki${cp}en`), cp.codePointAt(0)!.toString(16)).toEqual({ ok: false, reason: 'chars' });
    }
  });
  it('BOM ở đầu/cuối không bị trim như khoảng trắng (CA không trim U+FEFF)', () => {
    expect(checkDirectoryQuery('\ufeffkien')).toEqual({ ok: false, reason: 'chars' });
    expect(checkDirectoryQuery('kien\ufeff')).toEqual({ ok: false, reason: 'chars' });
    expect(checkDirectoryQuery('\ufeff')).toEqual({ ok: false, reason: 'chars' });
  });
  it('khoảng trắng Unicode hai đầu được bỏ như Go TrimSpace', () => {
    expect(checkDirectoryQuery('\u00a0\u3000ki\u0085\u2003')).toEqual({ ok: true, q: 'ki' });
  });
  it('dấu _ cho reason riêng để gợi ý; lẫn ký tự cấm khác thì là chars', () => {
    expect(checkDirectoryQuery('kien_nguyen')).toEqual({ ok: false, reason: 'underscore' });
    expect(checkDirectoryQuery('_')).toEqual({ ok: false, reason: 'underscore' });
    expect(checkDirectoryQuery('ki_*')).toEqual({ ok: false, reason: 'chars' });
    expect(checkDirectoryQuery('ki_\u200b')).toEqual({ ok: false, reason: 'chars' });
  });
  it('ký tự cấm được báo trước lỗi độ dài', () => {
    expect(checkDirectoryQuery('*')).toEqual({ ok: false, reason: 'chars' });
    expect(checkDirectoryQuery('a'.repeat(70) + '_')).toEqual({ ok: false, reason: 'underscore' });
  });
  it('đếm độ dài theo byte UTF-8, không theo ký tự', () => {
    expect(utf8Length('ệ')).toBe(3);
    expect(utf8Length('😀')).toBe(4);
    // 1 ký tự nhưng 3 byte: đủ tối thiểu 2 byte như CA
    expect(checkDirectoryQuery('ệ').ok).toBe(true);
    expect(checkDirectoryQuery('😀').ok).toBe(true);
    // 21 chữ "ệ" = 63 byte hợp lệ; 22 chữ = 66 byte quá dài dù chỉ 22 ký tự
    expect(checkDirectoryQuery('ệ'.repeat(21)).ok).toBe(true);
    expect(checkDirectoryQuery('ệ'.repeat(22))).toEqual({ ok: false, reason: 'long' });
    // Tiếng Việt có dấu: 47 ký tự = 62 byte hợp lệ; 63 ký tự (< 64) nhưng 83 byte thì bị từ chối như CA
    const name = 'Nguyễn Hữu Kiên ';
    expect(checkDirectoryQuery(name.repeat(3)).ok).toBe(true);
    const long = name.repeat(4).trim();
    expect([...long].length).toBeLessThanOrEqual(64);
    expect(checkDirectoryQuery(long)).toEqual({ ok: false, reason: 'long' });
    // 64 byte đúng: 20 chữ "ệ" (60) + 4 chữ ASCII
    expect(checkDirectoryQuery('ệ'.repeat(20) + 'abcd').ok).toBe(true);
    expect(checkDirectoryQuery('ệ'.repeat(20) + 'abcde')).toEqual({ ok: false, reason: 'long' });
  });
});

describe('DIRECTORY_HINTS (gợi ý tiếng Việt)', () => {
  it('underscore: nói không tìm được theo _ và gợi ý phần trước _, họ/tên, email', () => {
    const m = DIRECTORY_HINTS.underscore;
    expect(m).toContain('gạch dưới');
    expect(m).toContain('phần trước dấu _');
    expect(m).toContain('họ/tên');
    expect(m).toContain('email');
  });
  it('chars: liệt kê các ký tự cấm và nhắc ký tự điều khiển/ẩn', () => {
    const m = DIRECTORY_HINTS.chars;
    for (const c of ['*', '"', '%', '_', '\\']) expect(m).toContain(c);
    expect(m).toContain('điều khiển');
    expect(m).toContain('ẩn');
  });
  it('long nói đơn vị byte; mọi lý do đều có thông điệp', () => {
    expect(DIRECTORY_HINTS.long).toContain('byte');
    for (const r of ['short', 'long', 'chars', 'underscore'] as const) expect(DIRECTORY_HINTS[r].length).toBeGreaterThan(10);
  });
});

describe('directoryErrorMessage', () => {
  it('429 nói thử lại sau, kèm số giây nếu có', () => {
    expect(directoryErrorMessage(new ApiError(429, 'x', 5))).toContain('5 giây');
    expect(directoryErrorMessage(new ApiError(429, 'x'))).toContain('thử lại sau');
  });
  it('502 và 409 có thông điệp tiếng Việt riêng, không lộ thông điệp thô', () => {
    expect(directoryErrorMessage(new ApiError(502, 'upstream boom'))).toContain('Keycloak');
    expect(directoryErrorMessage(new ApiError(502, 'upstream boom'))).not.toContain('boom');
    expect(directoryErrorMessage(new ApiError(409, 'disabled'))).toContain('chưa bật');
  });
  it('403 keycloak_forbidden nêu quyền view-users; auth_time_missing nêu claim; 403 thường giữ nguyên', () => {
    const forb = directoryErrorMessage(new ApiError(403, 'CA: thiếu quyền', undefined, { code: 'keycloak_forbidden' }));
    expect(forb).toContain('view-users');
    expect(forb).toContain('CA: thiếu quyền');
    expect(directoryErrorMessage(new ApiError(403, 'thiếu', undefined, { code: 'auth_time_missing' }))).toContain('auth_time');
  });
  it('mã khác dùng thông điệp của ApiError', () => {
    expect(directoryErrorMessage(new ApiError(403, 'Bạn không đủ quyền'))).toBe('Bạn không đủ quyền');
    expect(directoryErrorMessage(new ApiError(0, 'Không kết nối được'))).toBe('Không kết nối được');
  });
});

describe('createDirectorySearch', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  const alice: DirectoryUser = { username: 'alice', display_name: 'Alice A' };
  const bob: DirectoryUser = { username: 'bob' };

  function harness(search: (q: string, signal: AbortSignal) => Promise<DirectoryUser[]>) {
    const states: DirectoryState[] = [];
    const s = createDirectorySearch({ search, onState: (st) => states.push(st), delayMs: 250 });
    return { s, states, last: () => states[states.length - 1] };
  }

  it('debounce 250ms: gõ liên tiếp chỉ gọi API một lần với giá trị cuối', async () => {
    const search = vi.fn(async (q: string) => [{ username: q }]);
    const { s, last } = harness(search);
    s.query('al');
    await vi.advanceTimersByTimeAsync(200);
    s.query('ali');
    await vi.advanceTimersByTimeAsync(200);
    s.query('alic');
    expect(search).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(250);
    expect(search).toHaveBeenCalledTimes(1);
    expect(search.mock.calls[0]![0]).toBe('alic');
    expect(last()).toEqual({ status: 'ok', q: 'alic', items: [{ username: 'alic' }] });
  });

  it('truy vấn được trim trước khi gửi', async () => {
    const search = vi.fn(async (_q: string) => [alice]);
    const { s } = harness(search);
    s.query('  al  ');
    await vi.advanceTimersByTimeAsync(250);
    expect(search.mock.calls[0]![0]).toBe('al');
  });

  it('truy vấn ngắn/không hợp lệ không gọi API và hủy cái đang chờ', async () => {
    const search = vi.fn(async () => [alice]);
    const { s, last } = harness(search);
    s.query('al');
    s.query('a');
    expect(last()).toEqual({ status: 'invalid', reason: 'short' });
    s.query('a*');
    expect(last()).toEqual({ status: 'invalid', reason: 'chars' });
    s.query('kien_nguyen');
    expect(last()).toEqual({ status: 'invalid', reason: 'underscore' });
    s.query('ki\u200ben');
    expect(last()).toEqual({ status: 'invalid', reason: 'chars' });
    s.query('\ufeff');
    expect(last()).toEqual({ status: 'invalid', reason: 'chars' });
    s.query('');
    expect(last()).toEqual({ status: 'idle' });
    await vi.advanceTimersByTimeAsync(1000);
    expect(search).not.toHaveBeenCalled();
  });

  it('race: kết quả của truy vấn cũ về sau không ghi đè truy vấn mới', async () => {
    const resolvers: Record<string, (u: DirectoryUser[]) => void> = {};
    const signals: Record<string, AbortSignal> = {};
    const search = vi.fn(
      (q: string, signal: AbortSignal) =>
        new Promise<DirectoryUser[]>((res) => {
          resolvers[q] = res;
          signals[q] = signal;
        }),
    );
    const { s, last } = harness(search);
    s.query('al');
    await vi.advanceTimersByTimeAsync(250);
    s.query('bo'); // gõ tiếp khi "al" còn đang bay
    expect(signals.al!.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(250);
    resolvers.bo!([bob]);
    await vi.advanceTimersByTimeAsync(0);
    expect(last()).toEqual({ status: 'ok', q: 'bo', items: [bob] });
    resolvers.al!([alice]); // về muộn
    await vi.advanceTimersByTimeAsync(0);
    expect(last()).toEqual({ status: 'ok', q: 'bo', items: [bob] });
  });

  it('lỗi của truy vấn cũ bị bỏ qua; lỗi hiện tại ánh xạ sang tiếng Việt', async () => {
    const rejecters: Record<string, (e: unknown) => void> = {};
    const search = vi.fn((q: string) => new Promise<DirectoryUser[]>((_, rej) => (rejecters[q] = rej)));
    const { s, last } = harness(search);
    s.query('al');
    await vi.advanceTimersByTimeAsync(250);
    s.query('bo');
    await vi.advanceTimersByTimeAsync(250);
    rejecters.al!(new ApiError(502, 'x'));
    await vi.advanceTimersByTimeAsync(0);
    expect(last()).toEqual({ status: 'loading', q: 'bo' });
    rejecters.bo!(new ApiError(429, 'x', 3));
    await vi.advanceTimersByTimeAsync(0);
    expect(last()).toMatchObject({ status: 'error', q: 'bo', message: expect.stringContaining('3 giây'), canElevate: false });
  });

  it('403 keycloak_forbidden của token thường: trạng thái lỗi bật canElevate; token nâng quyền đã dùng thì không', async () => {
    const forbidden = new ApiError(403, 'CA: thiếu view-users', undefined, { code: 'keycloak_forbidden' });
    const search = vi.fn().mockRejectedValueOnce(forbidden).mockRejectedValueOnce(new ApiError(403, 'x', undefined, { code: 'keycloak_forbidden', usedElevatedToken: true }));
    const { s, last } = harness(search);
    s.query('al');
    await vi.advanceTimersByTimeAsync(250);
    expect(last()).toMatchObject({ status: 'error', canElevate: true, message: expect.stringContaining('view-users') });
    s.query('ali');
    await vi.advanceTimersByTimeAsync(250);
    expect(last()).toMatchObject({ status: 'error', canElevate: false });
  });

  it('query(raw, true) bỏ debounce: tìm lại ngay sau khi lấy quyền', async () => {
    const search = vi.fn(async () => [] as DirectoryUser[]);
    const { s, last } = harness(search);
    s.query('al', true);
    expect(search).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(0);
    expect(search).toHaveBeenCalledOnce();
    expect(last()).toMatchObject({ status: 'ok', q: 'al' });
  });

  it('cancel(): không gọi API, không báo kết quả đang bay', async () => {
    let resolve!: (u: DirectoryUser[]) => void;
    const search = vi.fn(() => new Promise<DirectoryUser[]>((r) => (resolve = r)));
    const { s, states } = harness(search);
    s.query('al');
    s.cancel();
    await vi.advanceTimersByTimeAsync(500);
    expect(search).not.toHaveBeenCalled();
    s.query('bo');
    await vi.advanceTimersByTimeAsync(250);
    const n = states.length;
    s.cancel();
    resolve([bob]);
    await vi.advanceTimersByTimeAsync(0);
    expect(states.length).toBe(n);
  });

  it('kết quả rỗng là trạng thái ok với danh sách rỗng', async () => {
    const { s, last } = harness(async () => []);
    s.query('zz');
    await vi.advanceTimersByTimeAsync(250);
    expect(last()).toEqual({ status: 'ok', q: 'zz', items: [] });
  });
});

describe('moveActive', () => {
  it('đi vòng và xử lý danh sách rỗng', () => {
    expect(moveActive(-1, 3, 'ArrowDown')).toBe(0);
    expect(moveActive(2, 3, 'ArrowDown')).toBe(0);
    expect(moveActive(-1, 3, 'ArrowUp')).toBe(2);
    expect(moveActive(0, 3, 'ArrowUp')).toBe(2);
    expect(moveActive(1, 3, 'ArrowUp')).toBe(0);
    expect(moveActive(1, 3, 'Home')).toBe(0);
    expect(moveActive(0, 3, 'End')).toBe(2);
    expect(moveActive(0, 0, 'ArrowDown')).toBe(-1);
  });
});

describe('resolveSubject (chọn bắt buộc)', () => {
  it('thư mục bật + loại user: chưa chọn thì lỗi, dù đã gõ tự do', () => {
    const r = resolveSubject({ directory: true, type: 'user', picked: '', free: 'kien' });
    expect(r.pickError).toBe(PICK_USER_ERROR);
    expect(r.subject).toBe('');
  });
  it('thư mục bật + loại user: dùng giá trị đã chọn, bỏ qua ô tự do', () => {
    expect(resolveSubject({ directory: true, type: 'user', picked: 'alice', free: 'other' })).toEqual({ subject: 'alice' });
  });
  it('thư mục tắt: giữ ô nhập tự do (trim)', () => {
    expect(resolveSubject({ directory: false, type: 'user', picked: '', free: '  kien ' })).toEqual({ subject: 'kien' });
  });
  it('loại nhóm luôn là nhập tự do, kể cả khi thư mục bật', () => {
    expect(resolveSubject({ directory: true, type: 'group', picked: 'alice', free: ' dev-team ' })).toEqual({ subject: 'dev-team' });
  });
});
