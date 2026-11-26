import { describe, expect, it } from 'vitest';
import { followColorScheme, themeFor, type SchemeQuery } from './theme';

function fakeQuery(matches: boolean) {
  const listeners = new Set<(e: { matches: boolean }) => void>();
  const q: SchemeQuery & { fire(m: boolean): void; count(): number } = {
    matches,
    addEventListener: (_t, l) => void listeners.add(l),
    removeEventListener: (_t, l) => void listeners.delete(l),
    fire: (m) => listeners.forEach((l) => l({ matches: m })),
    count: () => listeners.size,
  };
  return q;
}

describe('theme', () => {
  it('themeFor ánh xạ prefers-color-scheme', () => {
    expect(themeFor(true)).toBe('dark');
    expect(themeFor(false)).toBe('light');
  });

  it('đặt data-bs-theme ngay và theo dõi thay đổi, hủy được', () => {
    const attrs: Record<string, string> = {};
    const target = { setAttribute: (k: string, v: string) => void (attrs[k] = v) };
    const q = fakeQuery(true);
    const stop = followColorScheme(target, q);
    expect(attrs['data-bs-theme']).toBe('dark');
    q.fire(false);
    expect(attrs['data-bs-theme']).toBe('light');
    q.fire(true);
    expect(attrs['data-bs-theme']).toBe('dark');
    stop();
    expect(q.count()).toBe(0);
    q.fire(false);
    expect(attrs['data-bs-theme']).toBe('dark');
  });
});
