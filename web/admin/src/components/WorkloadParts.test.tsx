import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { WorkloadAccess } from '../api/types';
import { expectInertValue, HOSTILE_VALUES, parseRendered } from '../test/rendered';
import { RiskSummary, UntrustedBlock, VerifiedValue } from './WorkloadParts';

vi.mock('../auth/AuthProvider', () => ({ useAuth: () => ({ api: {} }) }));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: { workload_access: true }, loading: false, reload: () => undefined }) }));

const BIDI = /[‪-‮⁦-⁩​-‍﻿\u0000-\u001F\u007F]/;

describe('UntrustedBlock: lời khai của workload chỉ là văn bản thuần', () => {
  it.each(HOSTILE_VALUES)('giá trị %j không sinh thêm thẻ và hiện nguyên văn', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<UntrustedBlock label="nhãn" value={v} />), hostile);
  });

  it('nằm trong khối code (pre > code), không phải markup do lời khai tạo ra', () => {
    const r = parseRendered(renderToStaticMarkup(<UntrustedBlock label="nhãn" value="deploy" />));
    expect(r.tags.pre).toBe(1);
    expect(r.tags.code).toBe(1);
  });

  it('bỏ ký tự điều khiển và xuống dòng: không tạo thẻ mới từ <b> sau LF', () => {
    const html = renderToStaticMarkup(<UntrustedBlock label="nhãn" value={'a\n<b>x</b>\u001b[2J'} />);
    const r = parseRendered(html);
    expect(r.tags.b).toBeUndefined();
    expect(r.text).toContain('<b>x</b>');
    expect(html).not.toMatch(/[\n\u001b]/);
  });

  it('bỏ ký tự bidi và zero-width trong HTML đã render', () => {
    const html = renderToStaticMarkup(<UntrustedBlock label="nhãn" value={'ok‮gnp.evil⁦​'} />);
    expect(html).not.toMatch(BIDI);
    expect(parseRendered(html).text).toContain('ok gnp.evil');
  });

  it('cắt độ dài và báo đã cắt', () => {
    const html = renderToStaticMarkup(<UntrustedBlock label="nhãn" value={'x'.repeat(700)} max={500} />);
    const r = parseRendered(html);
    expect(r.text).toContain('…');
    expect(r.text).toContain('500');
    expect(r.text.replace(/\s+/g, '').length).toBeLessThan(700);
  });

  it('giá trị rỗng hiển thị dấu gạch, không hiển thị undefined', () => {
    const r = parseRendered(renderToStaticMarkup(<UntrustedBlock label="nhãn" value={undefined} />));
    expect(r.text).toContain('—');
    expect(r.text).not.toContain('undefined');
  });
});

describe('VerifiedValue: subject/issuer/claim từ token, có cảnh báo ký tự ẩn', () => {
  const render = (value: unknown, max?: number) => renderToStaticMarkup(<VerifiedValue value={value} max={max} />);

  it('sub có U+202E: không còn ký tự bidi trong HTML, có huy hiệu cảnh báo kèm mã U+202E', () => {
    const html = render('repo:acme/app:ref:refs/heads/main\u202Egnp.evil');
    expect(html).not.toMatch(BIDI);
    expect(html).toContain('U+202E');
    expect(html).toContain('badge bg-yellow-lt');
    expect(parseRendered(html).text).toContain('repo:acme/app:ref:refs/heads/main gnp.evil');
  });

  it('sub có zero-width U+200B: loại khỏi hiển thị và báo mã', () => {
    const html = render('alice\u200Bbob');
    expect(html).not.toMatch(BIDI);
    expect(html).toContain('U+200B');
    expect(parseRendered(html).text).toContain('alice bob');
    expect(html).not.toContain('bidi');
  });

  it('điều khiển ESC/CSI: không còn ký tự điều khiển, báo U+001B', () => {
    const html = render('deploy\u001b[2J\u0007');
    expect(html).not.toMatch(BIDI);
    expect(html).toContain('U+001B');
    expect(html).toContain('U+0007');
  });

  it('bidi (U+202E) hiện huy hiệu cảnh báo riêng màu đỏ', () => {
    const html = render('ok\u202Egnp');
    expect(html).toContain('badge bg-red-lt');
  });

  it('chuỗi sạch: không có huy hiệu cảnh báo', () => {
    const html = render('repo:acme/app:ref:refs/heads/main');
    expect(html).not.toContain('badge');
    expect(html).toBe(renderToStaticMarkup(<code className="text-break" title="repo:acme/app:ref:refs/heads/main">repo:acme/app:ref:refs/heads/main</code>));
  });

  it('tooltip (title) là bản đã làm sạch, không chứa ký tự ẩn gốc dù giá trị bị rút gọn', () => {
    const long = `${'a'.repeat(50)}\u202E${'b'.repeat(50)}`;
    const html = render(long, 40);
    expect(html).not.toMatch(BIDI);
    expect(parseRendered(html).text).toContain('…');
  });

  it('giá trị không tin cậy (thẻ HTML giả, ký tự ẩn) vẫn là văn bản thuần', () => {
    for (const hostile of HOSTILE_VALUES) {
      expectInertValue((v) => render(v), hostile);
    }
  });

  it('giá trị rỗng hoặc chỉ toàn ký tự ẩn: hiển thị dấu gạch và vẫn có cảnh báo', () => {
    const html = render('\u202E\u200B');
    const r = parseRendered(html);
    expect(r.text).toContain('—');
    expect(html).toContain('U+202E');
    expect(html).toContain('U+200B');
  });
});

const access = (over: Partial<WorkloadAccess> = {}): WorkloadAccess =>
  ({
    id: 'a1',
    name: 'deploy',
    target_type: 'server',
    servers: [{ id: 's1', name: 'web-prod-1', env: 'prod' }],
    account: 'root',
    profile: 'deploy-web',
    profile_version: 2,
    ttl_seconds: 300,
    source_cidrs: [],
    sensitive: true,
    sensitive_reasons: ['prod:web-prod-1'],
    status: 'pending',
    digest: 'abc',
    required_approvals: 1,
    requested_by: 'wl-x',
    created_at: '2026-12-15T00:00:00Z',
    ...over,
  }) as WorkloadAccess;

describe('RiskSummary: tóm tắt bằng lời, chỉ từ trường xác định', () => {
  it('mục nhạy cảm không có IP nguồn: có cảnh báo, vẫn không có khuyến nghị', () => {
    const r = parseRendered(renderToStaticMarkup(<RiskSummary access={access()} effectiveCidrs={[]} ttl={300} />));
    expect(r.text).toContain('web-prod-1');
    expect(r.text).toContain('IP nguồn');
    expect(r.text).toContain('Bấm duyệt là xác nhận');
    expect(r.text.toLowerCase()).not.toMatch(/khuyến nghị|gợi ý|tóm tắt bằng|recommend/);
  });

  it('có IP nguồn thì không cảnh báo thiếu IP', () => {
    const r = parseRendered(renderToStaticMarkup(<RiskSummary access={access()} effectiveCidrs={['10.0.0.0/8']} ttl={300} />));
    expect(r.text).not.toContain('không có IP nguồn');
  });

  it('tên server (dữ liệu do CA/kho cung cấp) được escape như mọi chuỗi khác', () => {
    expectInertValue(
      (v) => renderToStaticMarkup(<RiskSummary access={access({ sensitive: false, sensitive_reasons: undefined, servers: [{ id: 's', name: v, env: 'dev' }] })} effectiveCidrs={['10.0.0.0/8']} ttl={300} />),
      HOSTILE_VALUES[0]!,
    );
  });
});
