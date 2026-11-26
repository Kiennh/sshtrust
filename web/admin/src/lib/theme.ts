export type ThemeName = 'light' | 'dark';

/** Phần tối thiểu của MediaQueryList mà logic cần (để test không cần DOM). */
export interface SchemeQuery {
  matches: boolean;
  addEventListener(type: 'change', listener: (e: { matches: boolean }) => void): void;
  removeEventListener(type: 'change', listener: (e: { matches: boolean }) => void): void;
}

export interface ThemeTarget {
  setAttribute(name: string, value: string): void;
}

export const themeFor = (prefersDark: boolean): ThemeName => (prefersDark ? 'dark' : 'light');

/**
 * Đặt data-bs-theme theo prefers-color-scheme và cập nhật khi hệ điều hành đổi chế độ.
 * Trả về hàm hủy lắng nghe.
 */
export function followColorScheme(target: ThemeTarget, query: SchemeQuery): () => void {
  const apply = (dark: boolean) => target.setAttribute('data-bs-theme', themeFor(dark));
  const onChange = (e: { matches: boolean }) => apply(e.matches);
  apply(query.matches);
  query.addEventListener('change', onChange);
  return () => query.removeEventListener('change', onChange);
}
