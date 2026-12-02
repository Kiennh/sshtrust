import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { expectInertValue, HOSTILE_VALUES, parseRendered } from '../test/rendered';
import { SafeTrans } from './SafeTrans';

// Ratchet: `Trans` của react-i18next đưa GIÁ TRỊ nội suy vào chuỗi rồi phân tích như markup (escapeValue của portal
// là false). Mọi chỗ dùng Trans phải đi qua SafeTrans để chuỗi động không bao giờ vào chuỗi bản dịch.
const sources = import.meta.glob('../**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

describe('SafeTrans: chuỗi động không thành markup', () => {
  it.each(HOSTILE_VALUES)('chuỗi %j hiện nguyên văn như văn bản (không sinh thẻ)', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<SafeTrans i18nKey="deviceKeyCell.serial" text={{ serial: v }} components={{ code: <code /> }} />), hostile);
  });

  it('chuỗi rỗng không sinh nội dung và không lỗi', () => {
    const r = parseRendered(renderToStaticMarkup(<SafeTrans i18nKey="deviceKeyCell.serial" text={{ serial: '' }} components={{ code: <code /> }} />));
    expect(r.tags).toEqual({ code: 1 });
    expect(r.text.trim().endsWith(':')).toBe(true);
  });

  it('giá trị số (values) vẫn nội suy đúng', () => {
    const r = parseRendered(renderToStaticMarkup(<SafeTrans i18nKey="revokedCerts.certs" values={{ n: 3 }} components={{ strong: <strong /> }} />));
    expect(r.tags).toEqual({ strong: 1 });
    expect(r.text).toContain('3');
  });

  it('nhiều chuỗi động trong một bản dịch đều an toàn', () => {
    const hostile = '<b>x</b>';
    const r = parseRendered(
      renderToStaticMarkup(
        <SafeTrans i18nKey="deviceDelete.intro" text={{ label: hostile, id: hostile, status: hostile }} components={{ strong: <strong />, code: <code /> }} />,
      ),
    );
    expect(r.tags).toEqual({ strong: 1, code: 1 });
    expect(r.text).toContain(`Xoá hẳn thiết bị ${hostile}`);
  });
});

describe('ratchet: không còn Trans trực tiếp ngoài SafeTrans', () => {
  it('không import Trans từ react-i18next và không dùng <Trans> ở file nào khác', () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !/\.test\.(ts|tsx)$/.test(path) && path !== './SafeTrans.tsx' && !path.includes('/test/'))
      .filter(([, src]) => /<Trans[\s/>]/.test(src) || /import\s*\{[^}]*\bTrans\b[^}]*\}\s*from\s*['"]react-i18next['"]/.test(src))
      .map(([path]) => path);
    expect(offenders).toEqual([]);
  });

  it('không dùng dangerouslySetInnerHTML trong portal', () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !/\.test\.(ts|tsx)$/.test(path))
      .filter(([, src]) => src.includes('dangerouslySetInnerHTML='))
      .map(([path]) => path);
    expect(offenders).toEqual([]);
  });
});
