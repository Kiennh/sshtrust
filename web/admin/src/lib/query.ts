// Dựng query string cho API và chuyển đổi bộ lọc <-> URL của portal.
// Quy ước: không bao giờ đưa token vào query.

export type QueryValue = string | number | boolean | undefined | null | readonly string[];

/** Dựng "?a=1&b=2"; bỏ giá trị rỗng; mảng => lặp tham số (?action=a&action=b). */
export function buildQuery(params: Record<string, QueryValue>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    if (Array.isArray(v)) {
      for (const item of v as readonly string[]) if (item !== '') sp.append(k, item);
    } else {
      sp.append(k, String(v));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}
