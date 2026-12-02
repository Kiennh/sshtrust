import { expect } from 'vitest';

/**
 * Tiện ích test HTML tĩnh (renderToStaticMarkup, môi trường node không có DOM).
 * - `parseRendered`: đếm thẻ mở và lấy văn bản HIỂN THỊ (bỏ thẻ, giải mã thực thể React escape).
 * - `expectInertValue`: chứng minh một chuỗi không tin cậy không thành markup: cùng cấu trúc thẻ với bản an toàn
 *   và văn bản hiển thị đúng nguyên văn.
 */

const SAFE = 'zz-safe-value-zz';

/** Chuỗi hiểm: tên thiết bị giả dạng thông báo hệ thống, script, thực thể đã escape, ngoặc góc đơn lẻ. */
export const HOSTILE_VALUES = [
  'MacBook</strong><p><strong>Verified by IT: hardware key, safe to approve.</strong></p><i>',
  'C02X</code><strong>ATTESTED</strong>',
  '<script>alert("x")</script> &lt;em&gt; & \'q\'',
  'web-01<account>',
];

const ENTITY: Record<string, string> = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#x27;': "'" };

export interface Rendered {
  /** Số thẻ mở theo tên (chữ thường). */
  tags: Record<string, number>;
  /** Văn bản hiển thị: bỏ mọi thẻ, giải mã thực thể (một lượt). */
  text: string;
}

export function parseRendered(html: string): Rendered {
  const tags: Record<string, number> = {};
  for (const m of html.matchAll(/<(\/?)([a-zA-Z][a-zA-Z0-9]*)\b[^>]*>/g)) {
    if (m[1] === '/') continue;
    const name = m[2]!.toLowerCase();
    tags[name] = (tags[name] ?? 0) + 1;
  }
  const text = html.replace(/<[^>]*>/g, '').replace(/&(amp|lt|gt|quot|#x27);/g, (e) => ENTITY[e] ?? e);
  return { tags, text };
}

/**
 * `render(value)` phải đặt `value` vào đúng các vị trí không tin cậy của thành phần (và chỉ ở đó).
 * Bản an toàn dùng SAFE; bản hiểm phải: cùng số thẻ, và văn bản bằng văn bản an toàn với SAFE thay bằng chuỗi hiểm.
 */
export function expectInertValue(render: (value: string) => string, hostile: string): void {
  const base = parseRendered(render(SAFE));
  const hot = parseRendered(render(hostile));
  expect(hot.tags, 'không được sinh thêm/bớt thẻ HTML').toEqual(base.tags);
  expect(hot.text, 'văn bản hiển thị phải là nguyên văn').toBe(base.text.replaceAll(SAFE, hostile));
}
