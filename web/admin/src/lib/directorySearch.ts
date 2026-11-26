// Logic thuần của ô chọn người dùng từ thư mục Keycloak (không phụ thuộc React để test được):
// kiểm tra truy vấn, debounce + hủy kết quả cũ, ánh xạ lỗi sang tiếng Việt, chọn bắt buộc khi submit.

import { ApiError } from '../api/client';
import type { DirectoryUser, SubjectType } from '../api/types';

export const DIRECTORY_MIN_QUERY = 2;
export const DIRECTORY_MAX_QUERY = 64;
export const DIRECTORY_LIMIT = 10;
export const DIRECTORY_DEBOUNCE_MS = 250;

/** Khớp ràng buộc của CA: không chứa `*`, `"` hay ký tự điều khiển. */
const RE_BAD_QUERY_CHAR = /[*"\x00-\x1f\x7f]/;

export type QueryCheck = { ok: true; q: string } | { ok: false; reason: 'short' | 'long' | 'chars' };

/** Bỏ khoảng trắng hai đầu rồi kiểm tra theo ràng buộc của endpoint (2..64 ký tự). */
export function checkDirectoryQuery(raw: string): QueryCheck {
  const q = raw.trim();
  if (RE_BAD_QUERY_CHAR.test(q)) return { ok: false, reason: 'chars' };
  if ([...q].length < DIRECTORY_MIN_QUERY) return { ok: false, reason: 'short' };
  if ([...q].length > DIRECTORY_MAX_QUERY) return { ok: false, reason: 'long' };
  return { ok: true, q };
}

/** Thông điệp tiếng Việt cho lỗi tra cứu thư mục. */
export function directoryErrorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    switch (e.status) {
      case 429:
        return e.retryAfter
          ? `Tra cứu quá nhanh, thử lại sau ${e.retryAfter} giây.`
          : 'Tra cứu quá nhanh, vui lòng thử lại sau ít giây.';
      case 502:
        return 'Không tra cứu được Keycloak. Thử lại sau hoặc báo quản trị hệ thống.';
      case 409:
        return 'CA chưa bật thư mục người dùng Keycloak. Tải lại trang để dùng ô nhập thủ công.';
      default:
        return e.message;
    }
  }
  return e instanceof Error ? e.message : 'Đã xảy ra lỗi không xác định.';
}

export type DirectoryState =
  | { status: 'idle' }
  /** Truy vấn chưa hợp lệ để gửi (quá ngắn/dài/ký tự cấm). */
  | { status: 'invalid'; reason: 'short' | 'long' | 'chars' }
  | { status: 'loading'; q: string }
  | { status: 'ok'; q: string; items: DirectoryUser[] }
  | { status: 'error'; q: string; message: string };

export type DirectorySearchFn = (q: string, signal: AbortSignal) => Promise<DirectoryUser[]>;

export interface DirectorySearch {
  /** Báo nội dung ô nhập mới; huỷ lần gọi/chờ trước. */
  query: (raw: string) => void;
  /** Hủy mọi thứ đang chờ (đóng form, chọn xong, unmount). */
  cancel: () => void;
}

/**
 * Debounce + chống race: mỗi lần gõ tăng `gen`, hủy timer và request cũ (AbortController); kết quả của
 * lần cũ không bao giờ được báo qua `onState`. Truy vấn không hợp lệ không gọi API.
 */
export function createDirectorySearch(opts: {
  search: DirectorySearchFn;
  onState: (s: DirectoryState) => void;
  delayMs?: number;
}): DirectorySearch {
  const delay = opts.delayMs ?? DIRECTORY_DEBOUNCE_MS;
  let gen = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let ctrl: AbortController | undefined;

  function cancel() {
    gen++;
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
    ctrl?.abort();
    ctrl = undefined;
  }

  function query(raw: string) {
    cancel();
    const mine = gen;
    const check = checkDirectoryQuery(raw);
    if (!check.ok) {
      // Ô trống = chưa tìm; còn lại báo lý do để người dùng biết vì sao chưa có danh sách.
      opts.onState(raw.trim() === '' ? { status: 'idle' } : { status: 'invalid', reason: check.reason });
      return;
    }
    const q = check.q;
    opts.onState({ status: 'loading', q });
    timer = setTimeout(() => {
      timer = undefined;
      const c = new AbortController();
      ctrl = c;
      opts.search(q, c.signal).then(
        (items) => {
          if (mine === gen && !c.signal.aborted) opts.onState({ status: 'ok', q, items });
        },
        (e: unknown) => {
          if (mine === gen && !c.signal.aborted) opts.onState({ status: 'error', q, message: directoryErrorMessage(e) });
        },
      );
    }, delay);
  }

  return { query, cancel };
}

/** Di chuyển mục đang chọn trong listbox; -1 = chưa chọn mục nào. Có vòng quanh. */
export function moveActive(current: number, count: number, key: 'ArrowDown' | 'ArrowUp' | 'Home' | 'End'): number {
  if (count <= 0) return -1;
  switch (key) {
    case 'ArrowDown':
      return current < 0 || current >= count - 1 ? 0 : current + 1;
    case 'ArrowUp':
      return current <= 0 ? count - 1 : current - 1;
    case 'Home':
      return 0;
    case 'End':
      return count - 1;
  }
}

export const PICK_USER_ERROR = 'Chọn người dùng từ danh sách.';

/**
 * Xác định `subject` gửi lên khi submit. Chế độ thư mục + loại user: bắt buộc đã chọn (không có đường
 * gõ tự do); các trường hợp khác dùng giá trị nhập tay (đã trim).
 */
export function resolveSubject(opts: {
  directory: boolean;
  type: SubjectType;
  picked: string;
  free: string;
}): { subject: string; pickError?: string } {
  if (opts.directory && opts.type === 'user') {
    return opts.picked ? { subject: opts.picked } : { subject: '', pickError: PICK_USER_ERROR };
  }
  return { subject: opts.free.trim() };
}
