import { ApiError, CODE_CONFIG_MANAGED, CODE_HOST_ALLOW_EXISTS, CODE_HOST_ALLOW_LIMIT } from '../api/client';
import type { Features, HostAllowEntry, HostAllowServer } from '../api/types';

// Logic thuần cho "Hostname được phép cấp host certificate" (api/openapi.yaml 0.8.0, GET/POST/DELETE /v1/admin/host-allow).
// Kiểm tra ở portal chỉ để báo sớm: CA mới là nơi quyết định và thông điệp cuối cùng khi 400 luôn là của CA.

export const MAX_PATTERN_LEN = 253;
// Chỉ * và ? là ký tự đại diện; CA từ chối [ ] \ (không có lớp ký tự, tránh vượt ranh giới nhãn).
const GLOB_CHARS = /[*?]/;
const NAME_CHARS = /^[a-z0-9.*?-]+$/;
/** Tên chính xác là IPv6 thì có ':' (CA nhận "tên DNS/IP chính xác"). */
const EXACT_CHARS = /^[a-z0-9.:-]+$/;

/** CA bỏ khoảng trắng hai đầu và đổi chữ thường; portal làm trước để người dùng thấy đúng giá trị sẽ gửi. */
export function normalizePatternInput(raw: string): string {
  return raw.trim().toLowerCase();
}

/** Số nhãn (tách bởi '.') không chứa ký tự glob. */
export function literalLabels(pattern: string): number {
  return pattern.split('.').filter((l) => l !== '' && !GLOB_CHARS.test(l)).length;
}

/**
 * Kiểm tra nhẹ một mẫu đã chuẩn hóa (`normalizePatternInput`). Trả thông điệp tiếng Việt hoặc null.
 * Chỉ bắt lỗi hiển nhiên (rỗng, ký tự lạ, glob quá rộng); không thay thế kiểm tra của CA.
 */
export function validateHostAllowPattern(raw: string): string | null {
  const p = normalizePatternInput(raw);
  if (p === '') return 'Nhập mẫu hostname.';
  if (new TextEncoder().encode(p).length > MAX_PATTERN_LEN) return `Tối đa ${MAX_PATTERN_LEN} ký tự.`;
  const glob = GLOB_CHARS.test(p);
  if (glob ? !NAME_CHARS.test(p) : !EXACT_CHARS.test(p)) {
    if (/[[\]\\]/.test(p)) {
      return 'Không dùng [ ] hoặc \\ trong mẫu: chỉ * và ? là ký tự đại diện (CA không hỗ trợ lớp ký tự), ví dụ db-?.prod.evg.internal.';
    }
    return 'Chỉ dùng chữ thường a-z, số 0-9 và các ký tự - . * ? (không khoảng trắng, không ! ^ /).';
  }
  if (glob && literalLabels(p) < 2) {
    return 'Mẫu quá rộng: cần ít nhất 2 nhãn cố định (không có ký tự * hoặc ?), ví dụ *.prod.evg.internal.';
  }
  return null;
}

/** host_allow hiệu lực khác rỗng (features.host_allow): node_client của server xin host certificate theo hostname. */
export function hostAllowActive(features: Pick<Features, 'host_allow'> | null | undefined): boolean {
  return (features?.host_allow?.length ?? 0) > 0;
}

/** Khóa ổn định cho một dòng: cùng mẫu có thể xuất hiện ở cả hai nguồn. */
export function entryKey(e: Pick<HostAllowEntry, 'source' | 'pattern'>): string {
  return `${e.source}:${e.pattern}`;
}

/** Gỡ được khi nguồn admin; mẫu từ cấu hình CA chỉ đọc. */
export function canRemoveEntry(e: Pick<HostAllowEntry, 'source'>): boolean {
  return e.source === 'admin';
}

export const SOURCE_LABELS: Record<HostAllowEntry['source'], string> = {
  config: 'Cấu hình CA (chỉ đọc)',
  admin: 'Admin portal',
};

/** "tên (hostname)" cho một server bị ảnh hưởng. */
export function formatServer(s: Pick<HostAllowServer, 'name' | 'hostname'>): string {
  return `${s.name} (${s.hostname})`;
}

/** Cảnh báo cố định khi gỡ: chỉ ngăn cấp MỚI. */
export const REMOVE_NOTE =
  'Gỡ mẫu chỉ ngăn cấp mới: các server không bị sửa, không host certificate nào bị thu hồi, và host certificate đã cấp vẫn hợp lệ cho tới khi hết hạn.';

/** Câu mô tả số server bị ảnh hưởng khi gỡ (hiển thị trong hộp xác nhận và kết quả). */
export function describeAffected(servers: readonly HostAllowServer[], tense: 'future' | 'past'): string {
  if (servers.length === 0) {
    return tense === 'future'
      ? 'Không server nào mất khả năng xin host certificate mới (mọi server khớp mẫu này vẫn khớp mẫu khác).'
      : 'Không server nào bị ảnh hưởng.';
  }
  return tense === 'future'
    ? `${servers.length} server sẽ không còn xin được host certificate mới:`
    : `${servers.length} server không còn xin được host certificate mới:`;
}

/** "số mẫu admin / tối đa" cho phần tóm tắt. */
export function adminQuota(adminPatterns: number, maxAdmin: number): string {
  return `${adminPatterns}/${maxAdmin}`;
}

export interface HostAllowError {
  message: string | null;
  /** Danh sách đã cũ (mẫu không còn / đã có / đã đổi): nơi gọi tải lại. */
  stale: boolean;
}

function rateLimited(e: ApiError): string {
  const wait = e.retryAfter ? ` Thử lại sau khoảng ${e.retryAfter} giây.` : ' Thử lại sau ít phút.';
  return `Quá nhiều thao tác ghi host_allow (CA giới hạn 30 lần/phút mỗi quản trị viên).${wait}`;
}

/** Lỗi khi thêm mẫu. 400 giữ nguyên thông điệp tiếng Việt của CA; `message` null => dùng thông điệp chuẩn. */
export function describeAddError(e: unknown): HostAllowError {
  if (!(e instanceof ApiError)) return { message: null, stale: false };
  if (e.status === 429) return { message: rateLimited(e), stale: false };
  if (e.status === 409 && e.code === CODE_HOST_ALLOW_EXISTS) {
    return { message: e.message, stale: true };
  }
  if (e.status === 409 && e.code === CODE_HOST_ALLOW_LIMIT) {
    return { message: `${e.message} Gỡ bớt mẫu không dùng hoặc gộp bằng mẫu rộng hơn.`, stale: false };
  }
  return { message: null, stale: false };
}

/** Lỗi khi gỡ mẫu: 404 (đã bị gỡ) => tải lại; 409 config_managed => giải thích; 429 có Retry-After. */
export function describeRemoveError(e: unknown): HostAllowError {
  if (!(e instanceof ApiError)) return { message: null, stale: false };
  if (e.status === 429) return { message: rateLimited(e), stale: false };
  if (e.status === 409 && e.code === CODE_CONFIG_MANAGED) {
    return {
      message:
        'Mẫu này nằm trong policy.host_allow của cấu hình CA nên không gỡ được từ portal. Muốn bỏ, sửa file cấu hình CA rồi khởi động lại CA. Chưa có gì bị thay đổi.',
      stale: false,
    };
  }
  if (e.status === 404) {
    return { message: 'Không tìm thấy mẫu (có thể quản trị viên khác vừa gỡ). Danh sách sẽ được tải lại khi bạn đóng hộp thoại này.', stale: true };
  }
  return { message: null, stale: false };
}

/**
 * Lỗi 400 khi tạo/sửa server vì hostname nằm ngoài host_allow hiệu lực (thông điệp của CA nhắc `policy.host_allow`):
 * form server gợi ý mở mục "Host cert". Thông điệp tiếng Việt của CA vẫn được hiển thị nguyên văn.
 */
export function isHostAllowServerError(e: unknown): boolean {
  return e instanceof ApiError && e.status === 400 && e.message.includes('host_allow');
}
