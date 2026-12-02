import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { expectInertValue, HOSTILE_VALUES, parseRendered } from '../test/rendered';
import { ApproveDeviceIntro, RevokeDeviceIntro } from './DevicesPage';

vi.mock('../auth/AuthProvider', () => ({ useAuth: () => ({ api: {} }) }));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: {}, loading: false, reload: () => undefined }) }));

// Tên thiết bị do thiết bị tự khai (tối đa 64 byte, không chặn `<`/`>`) và serial/ID hiển thị trong hộp Duyệt/Thu hồi.
describe('DevicesPage: hộp Duyệt và Thu hồi thiết bị', () => {
  it('Duyệt: cấu trúc cố định là một đoạn với tên in đậm', () => {
    const r = parseRendered(renderToStaticMarkup(<ApproveDeviceIntro label="MacBook" />));
    expect(r.tags).toEqual({ p: 1, strong: 1 });
    expect(r.text).toContain('MacBook');
  });

  it('Thu hồi: cấu trúc cố định là một đoạn với tên in đậm và ID trong code', () => {
    const r = parseRendered(renderToStaticMarkup(<RevokeDeviceIntro label="MacBook" id="dev-1" />));
    expect(r.tags).toEqual({ p: 1, strong: 1, code: 1 });
    expect(r.text).toContain('MacBook');
    expect(r.text).toContain('dev-1');
  });

  it.each(HOSTILE_VALUES)('Duyệt: tên thiết bị %j hiện nguyên văn, không sinh phần tử', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<ApproveDeviceIntro label={v} />), hostile);
  });

  it.each(HOSTILE_VALUES)('Thu hồi: tên và ID %j hiện nguyên văn, không sinh phần tử', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<RevokeDeviceIntro label={v} id={v} />), hostile);
  });
});
