import { describe, expect, it } from 'vitest';

/**
 * Ratchet: mọi chữ tiếng Việt trong mã nguồn (ngoài src/i18n và file test) phải nằm trong catalog.
 * Quét bằng bộ tách token đơn giản (không dùng TypeScript compiler API vì typescript 7 không có API JS):
 *  1. bỏ comment (// và /* *\/), giữ xuống dòng;
 *  2. chuỗi '...', "..." và `...` có chữ Việt => vi phạm; nội dung chuỗi bị thay bằng rỗng;
 *  3. chữ Việt còn lại trong code (ngoài chuỗi, ngoài comment) chỉ có thể là văn bản JSX => vi phạm.
 */

// Mọi file nguồn trong src (không gồm src/i18n, file test) được nạp dạng text lúc build/test.
const sources = import.meta.glob('../**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;
const VI = /[ăâđêôơưàáảãạằắẳẵặầấẩẫậèéẻẽẹềếểễệìíỉĩịòóỏõọồốổỗộờớởỡợùúủũụừứửữựỳýỷỹỵ]/i;

/**
 * Ngoại lệ có tài liệu (không phải văn bản hiển thị):
 * - lib/elevated.ts: regex nhận diện chẩn đoán tiếng Việt CỦA CA cũ (CA < 0.16 không gửi code); chỉ để chọn gợi ý.
 */
const ALLOWED: { file: string; contains: string }[] = [{ file: 'lib/elevated.ts', contains: 'const INVALID_TOKEN = /token' }];

interface Hit {
  file: string;
  line: number;
  text: string;
}

export function scanSource(src: string): { line: number; text: string }[] {
  const hits: { line: number; text: string }[] = [];
  let code = '';
  let i = 0;
  const n = src.length;
  const lineOf = (pos: number) => src.slice(0, pos).split('\n').length;
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') {
        code += ' ';
        i++;
      }
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2);
      const end = e < 0 ? n : e + 2;
      for (; i < end; i++) code += src[i] === '\n' ? '\n' : ' ';
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      const start = i;
      let j = i + 1;
      let s = '';
      while (j < n && src[j] !== c && (c === '`' || src[j] !== '\n')) {
        if (src[j] === '\\') {
          s += src[j + 1] ?? '';
          j += 2;
          continue;
        }
        if (c === '`' && src[j] === '$' && src[j + 1] === '{') {
          let depth = 1;
          j += 2;
          while (j < n && depth > 0) {
            if (src[j] === '{') depth++;
            else if (src[j] === '}') depth--;
            j++;
          }
          s += ' ';
          continue;
        }
        s += src[j];
        j++;
      }
      if (VI.test(s)) hits.push({ line: lineOf(start), text: s.trim().slice(0, 100) });
      code += c + c;
      i = j + 1;
      continue;
    }
    code += c;
    i++;
  }
  code.split('\n').forEach((l, idx) => {
    if (VI.test(l)) hits.push({ line: idx + 1, text: l.trim().slice(0, 100) });
  });
  return hits;
}

function violations(): Hit[] {
  const found: Hit[] = [];
  for (const [path, src] of Object.entries(sources)) {
    // Khóa glob là đường dẫn tương đối với file này: '../x' là src/x, './x' là src/i18n/x.
    const rel = path.startsWith('./') ? `i18n/${path.slice(2)}` : path.replace(/^\.\.\//, '');
    if (rel.startsWith('i18n/') || rel.startsWith('test/') || /\.test\.(ts|tsx)$/.test(rel)) continue;
    for (const h of scanSource(src)) {
      const allowed = ALLOWED.some((a) => a.file === rel && h.text.includes(a.contains));
      if (!allowed) found.push({ file: rel, line: h.line, text: h.text });
    }
  }
  return found;
}

describe('ratchet: chữ Việt ngoài catalog', () => {
  it('quét được văn bản tiếng Việt (kiểm tra bộ quét)', () => {
    expect(scanSource("const a = 'Đã lưu';\n// Đây là comment\nconst b = 1;").map((h) => h.line)).toEqual([1]);
    expect(scanSource('return <p>\n  Đã thu hồi <strong>{n}</strong> chứng chỉ\n</p>;').length).toBeGreaterThan(0);
    expect(scanSource('/* Đây là comment */ const ok = "ok";')).toEqual([]);
  });

  it('không còn chữ Việt trong code (ngoài src/i18n, file test và ngoại lệ có tài liệu)', () => {
    expect(violations()).toEqual([]);
  });
});
