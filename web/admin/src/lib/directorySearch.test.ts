import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api/client';
import type { DirectoryUser } from '../api/types';
import {
  PICK_USER_ERROR,
  checkDirectoryQuery,
  createDirectorySearch,
  directoryErrorMessage,
  moveActive,
  resolveSubject,
  type DirectoryState,
} from './directorySearch';

describe('checkDirectoryQuery', () => {
  it('trim rồi yêu cầu 2..64 ký tự', () => {
    expect(checkDirectoryQuery('  ki  ')).toEqual({ ok: true, q: 'ki' });
    expect(checkDirectoryQuery('k')).toEqual({ ok: false, reason: 'short' });
    expect(checkDirectoryQuery('   k  ')).toEqual({ ok: false, reason: 'short' });
    expect(checkDirectoryQuery('a'.repeat(64)).ok).toBe(true);
    expect(checkDirectoryQuery('a'.repeat(65))).toEqual({ ok: false, reason: 'long' });
  });
  it('từ chối * " và ký tự điều khiển', () => {
    for (const bad of ['ki*', 'k"i', 'k\ni', 'ki\u0000x', 'ki\u007f']) {
      expect(checkDirectoryQuery(bad)).toEqual({ ok: false, reason: 'chars' });
    }
  });
  it('đếm theo ký tự, không theo UTF-16', () => {
    expect(checkDirectoryQuery('😀😀').ok).toBe(true);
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
    expect(last()).toMatchObject({ status: 'error', q: 'bo', message: expect.stringContaining('3 giây') });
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
