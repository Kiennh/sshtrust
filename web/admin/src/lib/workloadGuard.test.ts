import { describe, expect, it } from 'vitest';
import openapiSpec from '../../../../api/openapi.yaml?raw';
import { vi as viCatalog } from '../i18n/vi';
import { en as enCatalog } from '../i18n/en';
import { dangerRule } from './dangerous';

/**
 * Chốt "không có đường duyệt tự động" và "không có AI trong màn hình duyệt" (docs/vi/dev/plans/agent-clients.md, mục 1 và 10).
 * Test quét mã nguồn: đây là lớp chặn khi ai đó thêm đường tự duyệt, gợi ý bằng mô hình, hoặc gọi endpoint không có
 * trong openapi.
 */

const sources = import.meta.glob('../**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

/** Bỏ comment (// và /* *\/) để chỉ quét mã thực thi và chuỗi giao diện. */
function code(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:"'])\/\/[^\n]*/g, '$1');
}

const sourceFiles = Object.entries(sources)
  .map(([path, src]) => ({ rel: path.startsWith('./') ? `lib/${path.slice(2)}` : path.replace(/^\.\.\//, ''), src }))
  .filter(({ rel }) => !/\.test\.(ts|tsx)$/.test(rel) && !rel.startsWith('test/'));

const WORKLOAD_FILES = [
  'components/WorkloadParts.tsx',
  'components/WorkloadDialogs.tsx',
  'components/ExecVersionDialog.tsx',
  'pages/WorkloadsPage.tsx',
  'pages/WorkloadDetailPage.tsx',
  'pages/ExecProfilesPage.tsx',
  'lib/workloads.ts',
];

describe('không có đường duyệt tự động', () => {
  it('approveWorkloadAccess chỉ được gọi trong hộp ApproveAccessDialog (một lần bấm của admin)', () => {
    const callers = sourceFiles.filter(({ rel, src }) => rel !== 'api/client.ts' && code(src).includes('approveWorkloadAccess(')).map((f) => f.rel);
    expect(callers).toEqual(['components/WorkloadDialogs.tsx']);

    const dialogs = code(sources['../components/WorkloadDialogs.tsx']!);
    const call = dialogs.indexOf('approveWorkloadAccess(');
    expect(call).toBeGreaterThan(dialogs.indexOf('export function ApproveAccessDialog'));
    expect(call).toBeLessThan(dialogs.indexOf('export function RejectAccessDialog'));
    expect(dialogs.match(/approveWorkloadAccess\(/g)).toHaveLength(1);
  });

  it('không có hook tự chạy (useEffect) trong các màn hình workload: không gọi API duyệt khi tải trang', () => {
    for (const rel of WORKLOAD_FILES) {
      const src = sourceFiles.find((f) => f.rel === rel)?.src ?? '';
      expect(src, rel).not.toBe('');
      expect(code(src), rel).not.toMatch(/useEffect/);
    }
  });

  it('không có cờ, tên hàm hay chuỗi nào gợi ý tự duyệt, khuyến nghị hay tóm tắt bằng mô hình', () => {
    const forbidden = /auto[-_ ]?(approv|accept|decid)|autoApprov|suggest|recommend|\bllm\b|openai|anthropic|claude|gemini|\bAI\b/i;
    for (const rel of WORKLOAD_FILES) {
      const src = sourceFiles.find((f) => f.rel === rel)?.src ?? '';
      expect(code(src).match(forbidden), rel).toBeNull();
    }
    const texts = JSON.stringify({ vi: viCatalog.workloads, en: enCatalog.workloads, viE: viCatalog.execProfiles, enE: enCatalog.execProfiles });
    expect(texts).not.toMatch(/tự động duyệt|tự duyệt tự động|khuyến nghị|gợi ý|tóm tắt bằng|auto-?approv|recommend|suggest/i);
  });

  it('thao tác từ chối, tạm ngưng, thu hồi không đi qua đường reauth (đúng openapi) và không được coi là duyệt', () => {
    expect(dangerRule('POST', '/v1/admin/workloads/w1/suspend')).toBeNull();
    expect(dangerRule('POST', '/v1/admin/workloads/w1/revoke-certs')).toBeNull();
    expect(dangerRule('POST', '/v1/admin/workloads/w1/access/a1/reject')).toBeNull();
    expect(dangerRule('DELETE', '/v1/admin/workloads/w1/access/a1')).toBeNull();
  });

  it('mọi thao tác cấp quyền cần đăng nhập gần đây nằm trong danh sách nguy hiểm (token nâng quyền)', () => {
    expect(dangerRule('POST', '/v1/admin/workloads')).toBe('always');
    expect(dangerRule('POST', '/v1/admin/workloads/w1/resume')).toBe('always');
    expect(dangerRule('POST', '/v1/admin/workloads/w1/access')).toBe('always');
    expect(dangerRule('POST', '/v1/admin/workloads/w1/access/a1/approve')).toBe('always');
    expect(dangerRule('POST', '/v1/admin/exec-profiles/deploy-web/versions')).toBe('always');
  });
});

describe('chỉ gọi endpoint có trong api/openapi.yaml', () => {
  const openapiPaths = new Set(
    [...openapiSpec.matchAll(/^ {2}(\/v1\/admin\/(?:workloads|exec-profiles)[^:\s]*):\s*$/gm)].map((m) => normalize(m[1]!)),
  );

  function normalize(p: string): string {
    return p.replace(/\?.*$/, '').replace(/\$\{[^}]*\}/g, '*').replace(/\{[^}]*\}/g, '*');
  }

  it('đọc được các đường dẫn workload/exec-profile trong openapi', () => {
    expect(openapiPaths.size).toBeGreaterThanOrEqual(10);
  });

  it('mọi đường dẫn trong api/client.ts đều có trong openapi (cùng số tham số đường dẫn)', () => {
    const client = sources['../api/client.ts']!;
    const used = [...client.matchAll(/["'`](\/v1\/admin\/(?:workloads|exec-profiles)[^"'`]*)["'`]/g)].map((m) => normalize(m[1]!));
    expect(used.length).toBeGreaterThan(0);
    const unknown = used.filter((p) => !openapiPaths.has(p));
    expect(unknown).toEqual([]);
  });
});
