// Logic thuần của ô chọn người dùng từ thư mục Keycloak (không phụ thuộc React để test được):
// kiểm tra truy vấn, debounce + hủy kết quả cũ, ánh xạ lỗi sang tiếng Việt, chọn bắt buộc khi submit.

import { ApiError } from '../api/client';
import { canElevateToFix } from './apiErrors';
import { describeKeycloakAccessError } from './reauth';
import type { DirectoryUser, SubjectType } from '../api/types';

export const DIRECTORY_MIN_QUERY = 2;
export const DIRECTORY_MAX_QUERY = 64;
export const DIRECTORY_LIMIT = 10;
export const DIRECTORY_DEBOUNCE_MS = 250;

/**
 * Khớp ràng buộc của CA (api/openapi.yaml, GET /v1/admin/directory/users, tham số q): không chứa
 * `*` `"` `%` `_` `\`, ký tự điều khiển (Unicode Cc) và ký tự định dạng ẩn (Cf: zero-width, bidi, BOM).
 */
const RE_FORBIDDEN_PUNCT = /[*"%_\\]/;
const RE_HIDDEN_CHAR = /[\p{Cc}\p{Cf}]/u;

/**
 * Khoảng trắng hai đầu mà CA (Go strings.TrimSpace = Unicode White_Space) bỏ đi. Không dùng String.trim():
 * nó còn bỏ cả U+FEFF (Cf) mà CA coi là ký tự cấm, và bỏ sót U+0085.
 */
const RE_EDGE_SPACE =
  /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/gu;

export type QueryInvalidReason = 'short' | 'long' | 'chars' | 'underscore';
export type QueryCheck = { ok: true; q: string } | { ok: false; reason: QueryInvalidReason };

function trimSpace(s: string): string {
  return s.replace(RE_EDGE_SPACE, '');
}

const utf8 = new TextEncoder();
/** CA đếm độ dài q theo byte UTF-8 (không phải ký tự). */
export function utf8Length(s: string): number {
  return utf8.encode(s).length;
}

/**
 * Bỏ khoảng trắng hai đầu rồi kiểm tra theo ràng buộc của endpoint: 2..64 byte UTF-8, không có ký tự cấm.
 * `underscore` = ký tự cấm duy nhất là `_` (để gợi ý riêng vì username thường có dấu gạch dưới).
 */
export function checkDirectoryQuery(raw: string): QueryCheck {
  const q = trimSpace(raw);
  if (RE_HIDDEN_CHAR.test(q)) return { ok: false, reason: 'chars' };
  if (RE_FORBIDDEN_PUNCT.test(q)) {
    const onlyUnderscore = !/[*"%\\]/.test(q);
    return { ok: false, reason: onlyUnderscore ? 'underscore' : 'chars' };
  }
  const n = utf8Length(q);
  if (n < DIRECTORY_MIN_QUERY) return { ok: false, reason: 'short' };
  if (n > DIRECTORY_MAX_QUERY) return { ok: false, reason: 'long' };
  return { ok: true, q };
}

/** Gợi ý tiếng Việt cho truy vấn không hợp lệ (hiện ngay trong combobox, không gửi request). */
export const DIRECTORY_HINTS: Record<QueryInvalidReason, string> = {
  short: `Nhập ít nhất ${DIRECTORY_MIN_QUERY} ký tự để tìm.`,
  long: `Ô tìm quá dài (tối đa ${DIRECTORY_MAX_QUERY} byte; chữ có dấu chiếm 2-3 byte). Hãy gõ ngắn lại.`,
  chars:
    'Không tìm được theo các ký tự * " % _ \\ hoặc ký tự điều khiển/ẩn (kể cả khi dán từ nơi khác). ' +
    'Hãy bỏ chúng, gõ phần đầu của username, họ/tên hoặc email.',
  underscore:
    'Không tìm được theo dấu gạch dưới (_). Hãy gõ phần trước dấu _ (vd. "kien" thay cho "kien_nguyen"), họ/tên hoặc email.',
};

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
      case 403:
        // keycloak_forbidden: tài khoản admin thiếu view-users trên Keycloak; auth_time_missing: token thiếu claim.
        return describeKeycloakAccessError(e.code, e.message, 'directory') ?? e.message;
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
  | { status: 'invalid'; reason: QueryInvalidReason }
  | { status: 'loading'; q: string }
  | { status: 'ok'; q: string; items: DirectoryUser[] }
  /** `canElevate`: 403 keycloak_forbidden của token thường => UI hiện nút "Đăng nhập lấy quyền" rồi gõ/tìm lại. */
  | { status: 'error'; q: string; message: string; canElevate: boolean };

export type DirectorySearchFn = (q: string, signal: AbortSignal) => Promise<DirectoryUser[]>;

export interface DirectorySearch {
  /** Báo nội dung ô nhập mới; huỷ lần gọi/chờ trước. `immediate`: bỏ debounce (chạy lại sau khi lấy quyền). */
  query: (raw: string, immediate?: boolean) => void;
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

  function query(raw: string, immediate = false) {
    cancel();
    const mine = gen;
    const check = checkDirectoryQuery(raw);
    if (!check.ok) {
      // Ô trống = chưa tìm; còn lại báo lý do để người dùng biết vì sao chưa có danh sách.
      opts.onState(trimSpace(raw) === '' ? { status: 'idle' } : { status: 'invalid', reason: check.reason });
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
          if (mine === gen && !c.signal.aborted) opts.onState({ status: 'error', q, message: directoryErrorMessage(e), canElevate: canElevateToFix(e) });
        },
      );
    }, immediate ? 0 : delay);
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
