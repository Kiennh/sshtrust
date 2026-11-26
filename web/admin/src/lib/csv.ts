export const CSV_MAX_ROWS = 10000;

/** Đếm số bản ghi dữ liệu (không tính header), tôn trọng ô có dấu nháy chứa xuống dòng. */
export function countCsvRecords(text: string): number {
  let records = 0;
  let inQuotes = false;
  let pending = false; // có nội dung trong bản ghi hiện tại
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      inQuotes = !inQuotes; // "" (escape) bật rồi tắt, kết quả đúng
      pending = true;
    } else if (c === '\n' && !inQuotes) {
      if (pending) records++;
      pending = false;
    } else if (c !== '\r') {
      pending = true;
    }
  }
  if (pending) records++;
  return Math.max(0, records - 1);
}
