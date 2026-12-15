import { describe, expect, it } from 'vitest';
import type { ExecProfile, WorkloadAccess } from '../api/types';
import {
  broadRegexReasons,
  buildAccessRequest,
  hasBidiControl,
  hiddenCodePoints,
  buildCreateRequest,
  buildExecRequest,
  buildNarrowing,
  draftRegexWarnings,
  execDraftFrom,
  initialNarrowInput,
  isoToLocalInput,
  latestVersion,
  localInputToIso,
  noteProblem,
  parseCidrs,
  pendingTotal,
  placeholdersIn,
  sensitiveWithoutCidr,
  subjectProblem,
  untrustedView,
  type ExecDraft,
} from './workloads';

const access = (over: Partial<WorkloadAccess> = {}): WorkloadAccess =>
  ({
    id: 'a1',
    name: 'deploy',
    target_type: 'server',
    servers: [{ id: 's1', name: 'web-stg-1', env: 'staging' }],
    account: 'deploy',
    profile: 'deploy-web',
    profile_version: 2,
    ttl_seconds: 300,
    source_cidrs: ['10.0.0.0/8'],
    sensitive: false,
    expires_at: '2026-12-20T10:00:00.000Z',
    status: 'pending',
    digest: 'abc123',
    required_approvals: 1,
    requested_by: 'wl-web-deploy',
    created_at: '2026-12-15T00:00:00Z',
    ...over,
  }) as WorkloadAccess;

describe('ký tự ẩn/bidi trong claim và subject: hiddenCodePoints, hasBidiControl', () => {
  it('liệt kê mã U+XXXX của U+202E, zero-width và điều khiển, không lặp', () => {
    expect(hiddenCodePoints('repo:acme\u202Egnp.evil')).toEqual(['U+202E']);
    expect(hiddenCodePoints('alice\u200Bbob\u200B')).toEqual(['U+200B']);
    expect(hiddenCodePoints('a\u001b[2Jb\u0007')).toEqual(['U+001B', 'U+0007']);
    expect(hiddenCodePoints('ab\uD800c')).toEqual(['U+D800']);
  });

  it('chuỗi sạch và giá trị không phải chuỗi không có mã nào', () => {
    expect(hiddenCodePoints('repo:acme/app:ref:refs/heads/main')).toEqual([]);
    expect(hiddenCodePoints('người dùng tiếng Việt')).toEqual([]);
    expect(hiddenCodePoints(undefined)).toEqual([]);
    expect(hiddenCodePoints(42)).toEqual([]);
  });

  it('nhận diện ký tự đổi chiều (bidi) khác với zero-width thường', () => {
    expect(hasBidiControl('ok\u202Egnp')).toBe(true);
    expect(hasBidiControl('\u2067x\u2069')).toBe(true);
    expect(hasBidiControl('\u200Fx')).toBe(true);
    expect(hasBidiControl('alice\u200Bbob')).toBe(false);
    expect(hasBidiControl('plain')).toBe(false);
    expect(hasBidiControl(undefined)).toBe(false);
  });

  it('untrustedView loại U+202E khỏi văn bản hiển thị, còn hiddenCodePoints báo đã loại', () => {
    const hostile = 'repo:acme/app\u202Egnp.evil';
    expect(untrustedView(hostile).text).not.toMatch(/[\u202A-\u202E]/);
    expect(hiddenCodePoints(hostile)).toEqual(['U+202E']);
  });
});

describe('lời khai không tin cậy: untrustedView', () => {
  it('bỏ ký tự điều khiển và xuống dòng (không còn ESC, CR, LF)', () => {
    const v = untrustedView('deploy\x1b[31m\r\nAdmin: ok\u0000 tail');
    expect(v.text).not.toMatch(/[\u0000-\u001f\u007f]/);
    expect(v.text).toBe('deploy [31m Admin: ok tail');
  });

  it('bỏ ký tự bidi và zero-width (chống đảo chữ kiểu Trojan Source)', () => {
    const hostile = 'safe‮esrever⁦x⁩​‍end﻿';
    const v = untrustedView(hostile);
    expect(v.text).not.toMatch(/[‪-‮⁦-⁩​-‍﻿]/);
    expect(v.text).toBe('safe esrever x end');
  });

  it('bỏ ký tự vùng riêng và surrogate đơn lẻ', () => {
    const v = untrustedView('ab\uD800c');
    expect(v.text).toBe('a b c');
  });

  it('cắt theo số ký tự (code point), đánh dấu đã cắt', () => {
    const v = untrustedView('x'.repeat(600), 500);
    expect(v.truncated).toBe(true);
    expect([...v.text].length).toBe(501);
    expect(v.text.endsWith('…')).toBe(true);
  });

  it('không cắt chuỗi ngắn, không đánh dấu cắt', () => {
    expect(untrustedView('ngắn', 500)).toEqual({ text: 'ngắn', truncated: false });
  });

  it('giá trị không phải chuỗi thành rỗng', () => {
    expect(untrustedView(undefined)).toEqual({ text: '', truncated: false });
    expect(untrustedView(42)).toEqual({ text: '', truncated: false });
  });

  it('giữ nguyên markup thành văn bản (phần escape do React đảm nhiệm)', () => {
    expect(untrustedView('<script>x</script>').text).toBe('<script>x</script>');
  });
});

describe('ghi chú khi duyệt', () => {
  it('mục nhạy cảm: bắt buộc, tối thiểu 10 ký tự không tính khoảng trắng', () => {
    expect(noteProblem('   ', true)).toBe('required');
    expect(noteProblem('ngắn quá', true)).toBe('tooShort');
    expect(noteProblem('a b c d e', true)).toBe('tooShort');
    expect(noteProblem('mười ký tự ok', true)).toBeNull();
  });

  it('mục thường: không bắt buộc, nhưng vẫn kiểm định dạng', () => {
    expect(noteProblem('', false)).toBeNull();
    expect(noteProblem('ghi chú', false)).toBeNull();
    expect(noteProblem('a‮b', false)).toBe('control');
    expect(noteProblem('x'.repeat(501), false)).toBe('tooLong');
  });
});

describe('subject và tên', () => {
  it('cấm ký tự đại diện và :pull_request', () => {
    expect(subjectProblem('')).toBe('required');
    expect(subjectProblem('repo:evg/*')).toBe('wildcard');
    expect(subjectProblem('repo:evg/x:pull_request')).toBe('pullRequest');
    expect(subjectProblem('repo:evg/x:ref:refs/heads/main')).toBeNull();
  });
});

describe('CIDR', () => {
  it('tách theo dấu phẩy, khoảng trắng, bỏ trùng', () => {
    expect(parseCidrs('10.0.0.0/8, 192.168.1.0/24 10.0.0.0/8\n')).toEqual(['10.0.0.0/8', '192.168.1.0/24']);
  });
  it('sensitiveWithoutCidr chỉ đúng khi mục nhạy cảm và không còn CIDR', () => {
    expect(sensitiveWithoutCidr({ sensitive: true }, [])).toBe(true);
    expect(sensitiveWithoutCidr({ sensitive: true }, ['10.0.0.0/8'])).toBe(false);
    expect(sensitiveWithoutCidr({ sensitive: false }, [])).toBe(false);
  });
});

describe('thu hẹp khi duyệt (buildNarrowing)', () => {
  it('không đụng gì thì không gửi trường nào (trường vắng giữ nguyên ở CA)', () => {
    const a = access({ expires_at: '2026-12-20T10:00:30.000Z' });
    const r = buildNarrowing(a, initialNarrowInput(a));
    expect(r.errors).toEqual([]);
    expect(r.narrow).toEqual({});
    expect(r.effectiveCidrs).toEqual(['10.0.0.0/8']);
  });

  it('giảm TTL được; tăng TTL bị từ chối ở phía client', () => {
    const a = access({ ttl_seconds: 300 });
    const init = initialNarrowInput(a);
    expect(buildNarrowing(a, { ...init, ttl: '120' }).narrow).toEqual({ ttl_seconds: 120 });
    expect(buildNarrowing(a, { ...init, ttl: '600' }).errors).toEqual(['ttlWiden']);
    expect(buildNarrowing(a, { ...init, ttl: '30' }).errors).toEqual(['ttlRange']);
    expect(buildNarrowing(a, { ...init, ttl: '901' }).errors).toEqual(['ttlRange']);
  });

  it('không kéo dài hạn mục, không xóa hạn đã có', () => {
    const a = access({ expires_at: '2026-12-20T10:00:00.000Z' });
    const init = initialNarrowInput(a);
    expect(buildNarrowing(a, { ...init, expiresAt: isoToLocalInput('2026-12-21T10:00:00.000Z') }).errors).toEqual(['expiresWiden']);
    expect(buildNarrowing(a, { ...init, expiresAt: '' }).errors).toEqual(['expiresCleared']);
    const earlier = buildNarrowing(a, { ...init, expiresAt: isoToLocalInput('2026-12-19T10:00:00.000Z') });
    expect(earlier.errors).toEqual([]);
    expect(earlier.narrow.expires_at).toBe(localInputToIso(isoToLocalInput('2026-12-19T10:00:00.000Z')));
  });

  it('thêm hạn cho mục chưa có hạn là thu hẹp hợp lệ', () => {
    const a = access({ expires_at: undefined });
    const r = buildNarrowing(a, { ...initialNarrowInput(a), expiresAt: isoToLocalInput('2026-12-19T10:00:00.000Z') });
    expect(r.errors).toEqual([]);
    expect(r.narrow.expires_at).toBeDefined();
  });

  it('siết CIDR được; bỏ hết CIDR đang có bị từ chối', () => {
    const a = access({ source_cidrs: ['10.0.0.0/8', '192.168.0.0/16'] });
    const init = initialNarrowInput(a);
    const r = buildNarrowing(a, { ...init, cidrs: '10.1.0.0/16' });
    expect(r.narrow.source_cidrs).toEqual(['10.1.0.0/16']);
    expect(r.effectiveCidrs).toEqual(['10.1.0.0/16']);
    expect(buildNarrowing(a, { ...init, cidrs: '  ' }).errors).toEqual(['cidrCleared']);
    expect(buildNarrowing(a, { ...init, cidrs: 'không-phải-cidr' }).errors).toEqual(['cidrInvalid']);
  });

  it('thu hẹp server chỉ với mục nhóm hoặc tag', () => {
    const group = access({ target_type: 'server_group', servers: [] });
    expect(buildNarrowing(group, { ...initialNarrowInput(group), server: ' web-stg-2 ' }).narrow).toEqual({ server: 'web-stg-2' });
    const one = access({ target_type: 'server' });
    expect(buildNarrowing(one, { ...initialNarrowInput(one), server: 'x' }).narrow).toEqual({});
  });
});

describe('localInputToIso và isoToLocalInput', () => {
  it('vòng đi về giữ nguyên đến phút', () => {
    const iso = '2026-12-20T10:30:00.000Z';
    expect(localInputToIso(isoToLocalInput(iso))).toBe(iso);
  });
  it('rỗng và sai định dạng', () => {
    expect(isoToLocalInput(undefined)).toBe('');
    expect(isoToLocalInput('không phải ngày')).toBe('');
    expect(localInputToIso('')).toBe('');
    expect(localInputToIso('không phải ngày')).toBeNull();
  });
});

describe('form thêm mục quyền (buildAccessRequest)', () => {
  const base = {
    name: 'deploy',
    targetType: 'server' as const,
    target: 'web-stg-1',
    account: 'deploy',
    profile: 'deploy-web',
    profileVersion: '',
    ttl: '300',
    cidrs: '',
    expiresIn: '',
    reason: '',
  };

  it('dựng đúng đích: server, server_group hoặc tag', () => {
    expect(buildAccessRequest(base).request).toMatchObject({ server: 'web-stg-1', account: 'deploy', ttl_seconds: 300, profile: 'deploy-web' });
    expect(buildAccessRequest({ ...base, targetType: 'server_group' }).request).toMatchObject({ server_group: 'web-stg-1' });
    expect(buildAccessRequest({ ...base, targetType: 'tag' }).request).toMatchObject({ tag: 'web-stg-1' });
  });

  it('lỗi theo trường; không gửi khi sai', () => {
    const r = buildAccessRequest({ ...base, name: 'Sai Tên', account: '0bad', ttl: '5' });
    expect(r.request).toBeUndefined();
    expect(r.errors.map((e) => e.field).sort()).toEqual(['account', 'name', 'ttl']);
  });

  it('phiên bản profile chỉ hợp lệ khi có profile; hết hạn JIT là số nguyên không âm', () => {
    expect(buildAccessRequest({ ...base, profile: '', profileVersion: '2' }).errors).toEqual([{ field: 'profileVersion', problem: 'withoutProfile' }]);
    expect(buildAccessRequest({ ...base, expiresIn: '-1' }).errors).toEqual([{ field: 'expiresIn', problem: 'integer' }]);
  });

  it('lý do có ký tự bidi bị từ chối', () => {
    expect(buildAccessRequest({ ...base, reason: 'ok‮' }).errors).toEqual([{ field: 'reason', problem: 'control' }]);
  });
});

describe('form đăng ký workload (buildCreateRequest)', () => {
  const base = { name: 'web-deploy', kind: 'ci' as const, issuer: 'github', subject: 'repo:evg/web:ref:refs/heads/main', owner: '', description: '', claimLines: '', cidrs: '' };

  it('tách claim khóa=giá trị theo dòng', () => {
    const r = buildCreateRequest({ ...base, claimLines: 'repository=evg/web\njob_workflow_ref = evg/web/.github/workflows/d.yml@refs/heads/main' });
    expect(r.request?.claims).toEqual({ repository: 'evg/web', job_workflow_ref: 'evg/web/.github/workflows/d.yml@refs/heads/main' });
  });

  it('claim sai định dạng, trùng khóa hoặc có ký tự ẩn bị từ chối', () => {
    expect(buildCreateRequest({ ...base, claimLines: 'không có dấu bằng' }).errors).toEqual([{ field: 'claims', problem: 'format' }]);
    expect(buildCreateRequest({ ...base, claimLines: 'a=1\na=2' }).errors).toEqual([{ field: 'claims', problem: 'duplicate' }]);
    expect(buildCreateRequest({ ...base, claimLines: 'a=x‮y' }).errors).toEqual([{ field: 'claims', problem: 'control' }]);
  });

  it('subject có * bị từ chối trước khi gửi', () => {
    expect(buildCreateRequest({ ...base, subject: 'repo:evg/*' }).errors).toEqual([{ field: 'subject', problem: 'wildcard' }]);
  });
});

describe('exec profile', () => {
  const draft = (over: Partial<ExecDraft> = {}): ExecDraft => ({
    description: '',
    shell: false,
    argv: '/usr/bin/systemctl\nrestart\n{unit}',
    pty: false,
    maxRuntime: '60',
    params: [{ key: 'p1', name: 'unit', kind: 'enum', value: 'nginx, app' }],
    ...over,
  });

  it('lấy tên tham số từ placeholder {name}', () => {
    expect(placeholdersIn(['/bin/x', '--n={n}', 'a{b}c', '{ bad }'])).toEqual(['n', 'b']);
  });

  it('dựng yêu cầu: enum tách dấu phẩy, argv bỏ dòng trống', () => {
    const r = buildExecRequest(draft({ argv: '/bin/x\n\n{unit}' }));
    expect(r.errors).toEqual([]);
    expect(r.request).toEqual({ argv: ['/bin/x', '{unit}'], pty: false, max_runtime_seconds: 60, params: { unit: { enum: ['nginx', 'app'] } } });
  });

  it('shell tự do: argv null, không cần argv', () => {
    const r = buildExecRequest(draft({ shell: true, argv: '', params: [] }));
    expect(r.errors).toEqual([]);
    expect(r.request?.argv).toBeNull();
  });

  it('báo lỗi: argv rỗng, placeholder thiếu tham số, tham số trùng/thiếu giá trị, thời gian ngoài khoảng', () => {
    expect(buildExecRequest(draft({ argv: '  ' })).errors).toContainEqual({ kind: 'argvEmpty' });
    expect(buildExecRequest(draft({ params: [] })).errors).toContainEqual({ kind: 'argvPlaceholder', name: 'unit' });
    expect(buildExecRequest(draft({ params: [{ key: 'a', name: 'unit', kind: 'enum', value: 'x' }, { key: 'b', name: 'unit', kind: 'enum', value: 'y' }] })).errors).toContainEqual({ kind: 'paramName', name: 'unit', problem: 'duplicate' });
    expect(buildExecRequest(draft({ params: [{ key: 'a', name: 'unit', kind: 'regex', value: '  ' }] })).errors).toContainEqual({ kind: 'paramValue', name: 'unit' });
    expect(buildExecRequest(draft({ maxRuntime: '0' })).errors).toContainEqual({ kind: 'maxRuntime' });
    expect(buildExecRequest(draft({ maxRuntime: '3601' })).errors).toContainEqual({ kind: 'maxRuntime' });
  });

  it('bản nháp từ phiên bản cũ giữ đúng enum/regex và argv', () => {
    const p: ExecProfile = {
      name: 'deploy-web',
      version: 2,
      argv: ['/bin/x', '{unit}'],
      params: { unit: { enum: ['nginx'] }, tag: { regex: '^v[0-9]+$' } },
      pty: true,
      max_runtime_seconds: 120,
      created_by: 'alice',
      created_at: '2026-12-15T00:00:00Z',
    };
    const d = execDraftFrom(p);
    expect(d.argv).toBe('/bin/x\n{unit}');
    expect(d.params.map((x) => [x.name, x.kind, x.value])).toEqual([
      ['unit', 'enum', 'nginx'],
      ['tag', 'regex', '^v[0-9]+$'],
    ]);
    expect(d.pty).toBe(true);
    expect(d.maxRuntime).toBe('120');
  });

  it('cảnh báo regex quá rộng: khớp mọi chuỗi, quantifier không giới hạn, không neo', () => {
    expect(broadRegexReasons('.*')).toEqual(['matchAll', 'unanchored']);
    expect(broadRegexReasons('^.*$')).toEqual(['matchAll']);
    expect(broadRegexReasons('^\\S+$')).toEqual(['unbounded']);
    expect(broadRegexReasons('^[a-z]{1,8}$')).toEqual([]);
    expect(broadRegexReasons('[a-z]+')).toEqual(['unanchored']);
  });

  it('draftRegexWarnings chỉ xét tham số regex và bỏ qua enum và ô trống', () => {
    const out = draftRegexWarnings([
      { key: '1', name: 'a', kind: 'regex', value: '.*' },
      { key: '2', name: 'b', kind: 'enum', value: '.*' },
      { key: '3', name: 'c', kind: 'regex', value: '' },
      { key: '4', name: 'd', kind: 'regex', value: '^[a-z]{1,8}$' },
    ]);
    expect(out.map((x) => x.name)).toEqual(['a']);
  });

  it('latestVersion và pendingTotal', () => {
    const v = (version: number) => ({ name: 'p', version, argv: null, params: {}, pty: false, max_runtime_seconds: 60, created_by: 'a', created_at: '' }) as ExecProfile;
    expect(latestVersion([v(1), v(3), v(2)])?.version).toBe(3);
    expect(latestVersion([])).toBeUndefined();
    expect(pendingTotal([{ pending_access: 2 }, { pending_access: 0 }, { pending_access: 1 }])).toBe(3);
  });
});
