// Làm sạch chuỗi đến từ CA hoặc mạng trước khi hiển thị: bỏ ký tự điều khiển và ký tự định dạng ẩn (bidi, zero-width),
// gộp khoảng trắng, cắt độ dài. Dùng cho `error` và `params` của CA; không bao giờ dùng chuỗi đã làm sạch làm định dạng.

/** Giới hạn độ dài một đoạn văn bản từ CA hiển thị trên UI (ký tự sau khi làm sạch). */
export const MAX_DISPLAY_LENGTH = 300;

/** Tên tham số đặc biệt của i18next: không được để CA chèn vào (đổi ngôn ngữ, số nhiều, ngữ cảnh...). */
const RESERVED_PARAM_NAMES = new Set([
  'lng',
  'lngs',
  'ns',
  'count',
  'context',
  'defaultValue',
  'returnObjects',
  'returnDetails',
  'joinArrays',
  'postProcess',
  'keySeparator',
  'nsSeparator',
  'interpolation',
  'skipInterpolation',
  'replace',
  'fallbackLng',
]);

export function sanitizeText(value: unknown, max: number = MAX_DISPLAY_LENGTH): string {
  if (typeof value !== 'string') return '';
  // Cc: ký tự điều khiển (ESC, xuống dòng, tab...); Cf: ký tự định dạng ẩn (bidi override, zero-width).
  const cleaned = value.replace(/[\p{Cc}\p{Cf}]/gu, ' ').replace(/\s+/g, ' ').trim();
  return cleaned.length > max ? `${cleaned.slice(0, max)}…` : cleaned;
}

/**
 * Tham số nội suy từ CA: chỉ giữ tên hợp lệ không trùng tham số đặc biệt của i18next; giá trị được làm sạch.
 * Trả object rỗng nếu đầu vào không phải object.
 */
export function sanitizeParams(params: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!params || typeof params !== 'object' || Array.isArray(params)) return out;
  for (const [name, value] of Object.entries(params as Record<string, unknown>)) {
    if (!/^[a-z][A-Za-z0-9_]{0,31}$/.test(name) || RESERVED_PARAM_NAMES.has(name)) continue;
    if (typeof value !== 'string' && typeof value !== 'number') continue;
    out[name] = sanitizeText(String(value));
  }
  return out;
}
