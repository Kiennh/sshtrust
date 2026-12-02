import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  changeLanguage,
  detectLanguage,
  intlLocale,
  LANGUAGE_STORAGE_KEY,
  languageFromI18n,
  normalizeLanguage,
} from './index';

// Môi trường test là node: giả lập window/document tối thiểu để kiểm tra localStorage và <html lang>.
let store: Record<string, string>;
let htmlLang: string;
let storageBroken: boolean;

beforeEach(() => {
  store = {};
  htmlLang = '';
  storageBroken = false;
  vi.stubGlobal('window', {
    localStorage: {
      getItem: (k: string) => (k in store ? store[k]! : null),
      setItem: (k: string, v: string) => {
        if (storageBroken) throw new Error('QuotaExceededError');
        store[k] = String(v);
      },
    },
  });
  vi.stubGlobal('document', { documentElement: { get lang() { return htmlLang; }, set lang(v: string) { htmlLang = v; } } });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

afterAll(async () => {
  await changeLanguage('vi');
});

describe('chọn và lưu ngôn ngữ', () => {
  it('changeLanguage lưu lựa chọn vào localStorage và cập nhật <html lang>', async () => {
    await changeLanguage('en');
    expect(store[LANGUAGE_STORAGE_KEY]).toBe('en');
    expect(htmlLang).toBe('en');
    expect(languageFromI18n()).toBe('en');
    expect(intlLocale()).toBe('en-US');

    await changeLanguage('vi');
    expect(store[LANGUAGE_STORAGE_KEY]).toBe('vi');
    expect(htmlLang).toBe('vi');
    expect(intlLocale()).toBe('vi-VN');
  });

  it('lưu trữ bị chặn vẫn đổi ngôn ngữ trong bộ nhớ', async () => {
    storageBroken = true;
    await expect(changeLanguage('en')).resolves.toBeUndefined();
    expect(htmlLang).toBe('en');
    expect(languageFromI18n()).toBe('en');
  });

  it('lựa chọn đã lưu được ưu tiên hơn locale trình duyệt', () => {
    store[LANGUAGE_STORAGE_KEY] = 'en';
    expect(detectLanguage('vi-VN')).toBe('en');
  });

  it('không có lựa chọn: vi* chọn tiếng Việt, các locale khác chọn en', () => {
    expect(detectLanguage('vi-VN')).toBe('vi');
    expect(detectLanguage('fr-FR')).toBe('en');
    expect(detectLanguage(null)).toBe('en');
  });

  it('normalizeLanguage nhận dạng vi*/en* và bỏ giá trị lạ', () => {
    expect(normalizeLanguage('EN-gb')).toBe('en');
    expect(normalizeLanguage('vi')).toBe('vi');
    expect(normalizeLanguage('de')).toBeNull();
    expect(normalizeLanguage('')).toBeNull();
  });
});
