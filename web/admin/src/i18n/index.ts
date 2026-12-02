import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import { vi, type Catalog } from './vi';
import { en } from './en';

// Catalog được nhúng lúc build (không tải từ mạng/file lúc chạy). vi là ngôn ngữ gốc và là fallback cuối.
export const resources = {
  vi: { translation: vi },
  en: { translation: en },
} as const;

export type SupportedLanguage = keyof typeof resources;
export const SUPPORTED_LANGUAGES: readonly SupportedLanguage[] = ['vi', 'en'];
export const LANGUAGE_STORAGE_KEY = 'sshtrust.language';
/** Ngôn ngữ mặc định khi không có lựa chọn tường minh và trình duyệt không dùng tiếng Việt (docs/i18n.md). */
export const DEFAULT_LANGUAGE: SupportedLanguage = 'en';

export function normalizeLanguage(value: string | null | undefined): SupportedLanguage | null {
  if (!value) return null;
  const v = value.toLowerCase();
  return v.startsWith('vi') ? 'vi' : v.startsWith('en') ? 'en' : null;
}

function readStoredLanguage(): SupportedLanguage | null {
  try {
    if (typeof window === 'undefined') return null;
    return normalizeLanguage(window.localStorage.getItem(LANGUAGE_STORAGE_KEY));
  } catch {
    return null;
  }
}

/** Lựa chọn đã lưu > locale trình duyệt (vi* => vi) > en. */
export function detectLanguage(browserLanguage: string | null | undefined = typeof navigator === 'undefined' ? null : navigator.language): SupportedLanguage {
  return readStoredLanguage() ?? normalizeLanguage(browserLanguage) ?? DEFAULT_LANGUAGE;
}

export function setDocumentLanguage(language: SupportedLanguage): void {
  if (typeof document !== 'undefined') document.documentElement.lang = language;
}

export function initializeI18n(): SupportedLanguage {
  const language = detectLanguage();
  // Gắn instance cho react-i18next để useTranslation hoạt động cả khi render ngoài I18nextProvider (test, render tĩnh).
  void i18n.use(initReactI18next).init({
    resources,
    lng: language,
    fallbackLng: 'vi',
    supportedLngs: SUPPORTED_LANGUAGES,
    defaultNS: 'translation',
    // React escape nội dung khi render (t() trả chuỗi đưa vào JSX). Không đúng cho Trans: Trans parse chuỗi đã nội suy
    // như markup, nên mọi thành phần Trans phải đi qua SafeTrans (src/i18n/SafeTrans.tsx); test ratchet chặn `Trans` trực tiếp.
    interpolation: { escapeValue: false },
    // Tham số thiếu (CA không gửi) không được để lộ `{{name}}`: thay bằng từ trung tính theo ngôn ngữ đang dùng.
    missingInterpolationHandler: () => tKey('common.unknownValue'),
    keySeparator: '.',
    nsSeparator: false,
    initImmediate: false,
  });
  setDocumentLanguage(language);
  return language;
}

export async function changeLanguage(language: SupportedLanguage): Promise<void> {
  try {
    window.localStorage.setItem(LANGUAGE_STORAGE_KEY, language);
  } catch {
    // Private browsing and storage-blocking browsers still get an in-memory switch.
  }
  await i18n.changeLanguage(language);
  setDocumentLanguage(language);
}

export function languageFromI18n(): SupportedLanguage {
  return normalizeLanguage(i18n.language) ?? DEFAULT_LANGUAGE;
}

/** Locale cho Intl (ngày, số) theo ngôn ngữ đang chọn. */
export function intlLocale(): string {
  return languageFromI18n() === 'vi' ? 'vi-VN' : 'en-US';
}

/**
 * Dịch khóa lấy từ BẢNG CỐ ĐỊNH trong code (nhãn sự kiện audit, nhóm hành động...), không dùng khóa do CA gửi.
 * Khóa phải tồn tại trong catalog: test i18n.keys.test.ts đối chiếu các bảng này với vi/en.
 */
export function tKey(key: string, options?: Record<string, string | number>): string {
  return String(i18n.t(key as never, options as never));
}

/** Danh sách chuỗi theo khóa (mảng trong catalog, vd. quy tắc môi trường). */
export function tKeyList(key: string): string[] {
  const value: unknown = i18n.t(key as never, { returnObjects: true });
  return Array.isArray(value) ? value.map(String) : [];
}

export default i18n;

declare module 'i18next' {
  interface CustomTypeOptions {
    defaultNS: 'translation';
    resources: { translation: Catalog };
  }
}

// Module thuần (lib/) dùng i18n.t được ngay khi import; main.tsx gọi lại initializeI18n() để áp dụng lựa chọn tường minh.
initializeI18n();
