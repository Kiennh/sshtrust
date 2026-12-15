import type { ExecParam, ExecProfile, ExecProfileRequest, Workload, WorkloadAccess, WorkloadAccessRequest, WorkloadCreateRequest, WorkloadNarrowing, WorkloadTargetType } from '../api/types';
import { sanitizeText } from './sanitize';

// Logic thuần của trang Workloads và Exec profiles. Mọi ràng buộc ở đây chỉ để báo sớm cho admin; CA kiểm lại và quyết định.
// Không có hàm nào trong file này tự duyệt, đề xuất hay tóm tắt bằng mô hình: chỉ kiểm tra định dạng và so sánh với dữ liệu.

export const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,40}$/;
export const ACCOUNT_PATTERN = /^[a-z_][a-z0-9_-]{0,31}$/;
const CIDR_PATTERN = /^[0-9a-f.:]+\/\d{1,3}$/i;
export const TTL_MIN_SECONDS = 60;
export const TTL_MAX_SECONDS = 900;
export const TTL_DEFAULT_SECONDS = 300;
export const NOTE_MIN_CHARS = 10;
export const NOTE_MAX_CHARS = 500;
export const REASON_MAX_CHARS = 500;
export const SUBJECT_MAX_CHARS = 512;
export const CIDR_MAX_ITEMS = 20;
export const MAX_RUNTIME_MIN_SECONDS = 1;
export const MAX_RUNTIME_MAX_SECONDS = 3600;
/** Giới hạn hiển thị lời khai (CA cho tối đa 500 ký tự cho lý do/mô tả). */
export const UNTRUSTED_MAX_CHARS = 500;
export const LIST_LIMIT = 200;

const CONTROL_OR_HIDDEN = /[\p{Cc}\p{Cf}]/u;
const PRIVATE_OR_SURROGATE = /[\p{Co}\p{Cs}]/gu;

export interface UntrustedView {
  /** Văn bản thuần đã làm sạch: không ký tự điều khiển, bidi, zero-width; đã cắt độ dài. */
  text: string;
  truncated: boolean;
}

/**
 * Lời khai của workload (name, description, owner, reason): bỏ điều khiển, bidi/định dạng ẩn, ký tự vùng riêng và
 * thay xuống dòng bằng khoảng trắng; cắt theo số ký tự (code point). Kết quả LUÔN đưa vào React dưới dạng chuỗi
 * (React escape), không bao giờ dùng làm markup hay chuỗi định dạng.
 */
export function untrustedView(value: unknown, max: number = UNTRUSTED_MAX_CHARS): UntrustedView {
  if (typeof value !== 'string') return { text: '', truncated: false };
  const cleaned = sanitizeText(value.replace(PRIVATE_OR_SURROGATE, ' '), Number.MAX_SAFE_INTEGER);
  const chars = [...cleaned];
  if (chars.length <= max) return { text: cleaned, truncated: false };
  return { text: `${chars.slice(0, max).join('')}…`, truncated: true };
}

/** Chuỗi nằm trong khoảng ký tự điều khiển/ẩn: không được có trong ghi chú, lý do, claim. */
export function hasControlOrHidden(text: string): boolean {
  return CONTROL_OR_HIDDEN.test(text);
}

const HIDDEN_ALL = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}]/gu;
/** Ký tự đổi chiều hiển thị (bidi): LRM, RLM, ALM, LRE..RLO, LRI..PDI. Đây là loại có thể làm chữ hiển thị khác thứ tự thật. */
const BIDI_CONTROL = /[؜‎‏‪-‮⁦-⁩]/u;

/**
 * Mã các ký tự ẩn/điều khiển/vùng riêng/thay thế bị `untrustedView` loại khỏi một giá trị, dạng `U+XXXX`, không lặp.
 * Dùng để cảnh báo admin: chuỗi hiển thị có thể khác chuỗi CA/IdP thực sự lưu. Trả [] nếu không có gì bị loại.
 */
export function hiddenCodePoints(value: unknown): string[] {
  if (typeof value !== 'string') return [];
  const found = new Set<string>();
  for (const m of value.matchAll(HIDDEN_ALL)) {
    found.add(`U+${m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`);
  }
  return [...found];
}

/** Giá trị có ký tự đổi chiều (bidi override/isolate/mark) hay không: cảnh báo riêng vì dễ đánh lừa thị giác nhất. */
export function hasBidiControl(value: unknown): boolean {
  return typeof value === 'string' && BIDI_CONTROL.test(value);
}

export function nameProblem(name: string): 'required' | 'pattern' | null {
  if (name.trim() === '') return 'required';
  return NAME_PATTERN.test(name.trim()) ? null : 'pattern';
}

export function accountProblem(account: string): 'required' | 'pattern' | null {
  if (account.trim() === '') return 'required';
  return ACCOUNT_PATTERN.test(account.trim()) ? null : 'pattern';
}

export type SubjectProblem = 'required' | 'tooLong' | 'wildcard' | 'pullRequest' | 'control';

/** sub chính xác: cấm ký tự đại diện (* ? [) và `:pull_request` (CA cũng từ chối). */
export function subjectProblem(subject: string): SubjectProblem | null {
  const s = subject.trim();
  if (s === '') return 'required';
  if (hasControlOrHidden(s)) return 'control';
  if (s.length > SUBJECT_MAX_CHARS) return 'tooLong';
  if (/[*?[]/.test(s)) return 'wildcard';
  if (s.includes(':pull_request')) return 'pullRequest';
  return null;
}

/** Ghi chú khi duyệt/từ chối. Mục nhạy cảm: ít nhất 10 ký tự KHÔNG phải khoảng trắng. */
export type NoteProblem = 'required' | 'tooShort' | 'tooLong' | 'control';

export function noteProblem(note: string, sensitive: boolean): NoteProblem | null {
  if (hasControlOrHidden(note)) return 'control';
  const trimmed = note.trim();
  if ([...trimmed].length > NOTE_MAX_CHARS) return 'tooLong';
  const meaningful = [...trimmed].filter((c) => !/\s/u.test(c)).length;
  if (sensitive) {
    if (meaningful === 0) return 'required';
    if (meaningful < NOTE_MIN_CHARS) return 'tooShort';
  }
  return null;
}

/** Tách danh sách CIDR nhập tay (dấu phẩy, khoảng trắng hoặc xuống dòng), bỏ trùng và rỗng. */
export function parseCidrs(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean))];
}

export function cidrsProblem(items: string[]): 'format' | 'count' | null {
  if (items.length > CIDR_MAX_ITEMS) return 'count';
  return items.every((c) => CIDR_PATTERN.test(c)) ? null : 'format';
}

/** Mục nhạy cảm mà không có IP nguồn nào (sau khi thu hẹp): portal cảnh báo, không chặn. */
export function sensitiveWithoutCidr(access: Pick<WorkloadAccess, 'sensitive'>, effectiveCidrs: readonly string[]): boolean {
  return access.sensitive && effectiveCidrs.length === 0;
}

/** Chuyển ISO (UTC) sang giá trị của <input type="datetime-local"> theo múi giờ của trình duyệt (phút). */
export function isoToLocalInput(iso: string | undefined | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** Giá trị datetime-local => ISO UTC; '' => ''; sai định dạng => null. */
export function localInputToIso(local: string): string | null {
  if (local.trim() === '') return '';
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export interface NarrowInput {
  ttl: string;
  /** Giá trị datetime-local; giữ nguyên giá trị khởi tạo nghĩa là không đổi. */
  expiresAt: string;
  cidrs: string;
  server: string;
}

export type NarrowError = 'ttlRange' | 'ttlWiden' | 'expiresInvalid' | 'expiresWiden' | 'expiresCleared' | 'cidrCleared' | 'cidrInvalid';

export interface NarrowResult {
  /** Chỉ các trường THỰC SỰ đổi so với mục hiện tại; trường vắng giữ nguyên ở CA. */
  narrow: WorkloadNarrowing;
  errors: NarrowError[];
  /** Danh sách CIDR sau khi thu hẹp (hoặc hiện tại nếu không đổi). */
  effectiveCidrs: string[];
  /** Thu hẹp server (mục nhóm/tag). */
  effectiveServer?: string;
}

/**
 * Các trường thu hẹp khi duyệt. Ô nhập khởi tạo = giá trị hiện tại; so sánh chuỗi để không vô tình gửi thu hẹp
 * (làm tròn phút của datetime-local, khoảng trắng) cho trường người dùng không đụng tới.
 */
export function initialNarrowInput(a: WorkloadAccess): NarrowInput {
  return {
    ttl: String(a.ttl_seconds),
    expiresAt: isoToLocalInput(a.expires_at),
    cidrs: a.source_cidrs.join(', '),
    server: '',
  };
}

export function buildNarrowing(a: WorkloadAccess, input: NarrowInput): NarrowResult {
  const errors: NarrowError[] = [];
  const narrow: WorkloadNarrowing = {};
  const initial = initialNarrowInput(a);

  if (input.ttl !== initial.ttl) {
    const ttl = Number(input.ttl);
    if (!Number.isInteger(ttl) || ttl < TTL_MIN_SECONDS || ttl > TTL_MAX_SECONDS) errors.push('ttlRange');
    else if (ttl > a.ttl_seconds) errors.push('ttlWiden');
    else narrow.ttl_seconds = ttl;
  }

  if (input.expiresAt !== initial.expiresAt) {
    const iso = localInputToIso(input.expiresAt);
    if (iso === null) errors.push('expiresInvalid');
    else if (iso === '') {
      if (a.expires_at) errors.push('expiresCleared');
    } else if (!a.expires_at) {
      narrow.expires_at = iso;
    } else if (Date.parse(iso) > Date.parse(a.expires_at)) {
      errors.push('expiresWiden');
    } else {
      narrow.expires_at = iso;
    }
  }

  let effectiveCidrs = a.source_cidrs;
  if (input.cidrs !== initial.cidrs) {
    const next = parseCidrs(input.cidrs);
    if (a.source_cidrs.length > 0 && next.length === 0) errors.push('cidrCleared');
    else if (cidrsProblem(next)) errors.push('cidrInvalid');
    else {
      narrow.source_cidrs = next;
      effectiveCidrs = next;
    }
  }

  const server = input.server.trim();
  if (server !== '' && a.target_type !== 'server') narrow.server = server;

  return { narrow, errors, effectiveCidrs, ...(narrow.server ? { effectiveServer: narrow.server } : {}) };
}

export interface AccessFormInput {
  name: string;
  targetType: WorkloadTargetType;
  target: string;
  account: string;
  profile: string;
  profileVersion: string;
  ttl: string;
  cidrs: string;
  expiresIn: string;
  reason: string;
}

export type AccessField = 'name' | 'target' | 'account' | 'profile' | 'profileVersion' | 'ttl' | 'cidrs' | 'expiresIn' | 'reason';
export type FieldError = { field: AccessField; problem: string };

/** Dựng yêu cầu thêm mục quyền từ form. Lỗi trả về theo trường để hiển thị đúng chỗ. */
export function buildAccessRequest(input: AccessFormInput): { request?: WorkloadAccessRequest; errors: FieldError[] } {
  const errors: FieldError[] = [];
  const name = input.name.trim();
  const np = nameProblem(name);
  if (np) errors.push({ field: 'name', problem: np });

  const target = input.target.trim();
  if (target === '') errors.push({ field: 'target', problem: 'required' });

  const account = input.account.trim();
  const ap = accountProblem(account);
  if (ap) errors.push({ field: 'account', problem: ap });

  const profile = input.profile.trim();
  if (profile !== '' && !NAME_PATTERN.test(profile)) errors.push({ field: 'profile', problem: 'pattern' });

  const pvRaw = input.profileVersion.trim();
  let profileVersion: number | undefined;
  if (pvRaw !== '') {
    const pv = Number(pvRaw);
    if (!Number.isInteger(pv) || pv < 0) errors.push({ field: 'profileVersion', problem: 'integer' });
    else if (profile === '') errors.push({ field: 'profileVersion', problem: 'withoutProfile' });
    else profileVersion = pv;
  }

  const ttl = Number(input.ttl.trim());
  if (!Number.isInteger(ttl) || ttl < TTL_MIN_SECONDS || ttl > TTL_MAX_SECONDS) errors.push({ field: 'ttl', problem: 'range' });

  const cidrs = parseCidrs(input.cidrs);
  const cp = cidrsProblem(cidrs);
  if (cp) errors.push({ field: 'cidrs', problem: cp });

  const expRaw = input.expiresIn.trim();
  let expiresIn: number | undefined;
  if (expRaw !== '') {
    const e = Number(expRaw);
    if (!Number.isInteger(e) || e < 0) errors.push({ field: 'expiresIn', problem: 'integer' });
    else expiresIn = e;
  }

  const reason = input.reason.trim();
  if (hasControlOrHidden(reason)) errors.push({ field: 'reason', problem: 'control' });
  else if ([...reason].length > REASON_MAX_CHARS) errors.push({ field: 'reason', problem: 'tooLong' });

  if (errors.length) return { errors };
  const key = input.targetType === 'server' ? 'server' : input.targetType === 'server_group' ? 'server_group' : 'tag';
  const request: WorkloadAccessRequest = {
    name,
    [key]: target,
    account,
    ttl_seconds: ttl,
    ...(profile ? { profile } : {}),
    ...(profileVersion !== undefined ? { profile_version: profileVersion } : {}),
    ...(cidrs.length ? { source_cidrs: cidrs } : {}),
    ...(expiresIn !== undefined ? { expires_in_seconds: expiresIn } : {}),
    ...(reason ? { reason } : {}),
  } as WorkloadAccessRequest;
  return { request, errors };
}

export interface CreateFormInput {
  name: string;
  kind: 'ci' | 'agent';
  issuer: string;
  subject: string;
  owner: string;
  description: string;
  claimLines: string;
  cidrs: string;
}

export type CreateField = 'name' | 'issuer' | 'subject' | 'owner' | 'description' | 'claims' | 'cidrs';

/** Dựng yêu cầu đăng ký workload trước (admin). Claim nhập dạng `khóa=giá trị`, mỗi dòng một claim. */
export function buildCreateRequest(input: CreateFormInput): { request?: WorkloadCreateRequest; errors: { field: CreateField; problem: string }[] } {
  const errors: { field: CreateField; problem: string }[] = [];
  const np = nameProblem(input.name);
  if (np) errors.push({ field: 'name', problem: np });
  if (input.issuer.trim() === '') errors.push({ field: 'issuer', problem: 'required' });
  const sp = subjectProblem(input.subject);
  if (sp) errors.push({ field: 'subject', problem: sp });
  if (hasControlOrHidden(input.owner)) errors.push({ field: 'owner', problem: 'control' });
  if (hasControlOrHidden(input.description) || [...input.description.trim()].length > 500) errors.push({ field: 'description', problem: 'tooLong' });

  const claims: Record<string, string> = {};
  for (const raw of input.claimLines.split('\n')) {
    const line = raw.trim();
    if (line === '') continue;
    const eq = line.indexOf('=');
    const key = eq > 0 ? line.slice(0, eq).trim() : '';
    const value = eq > 0 ? line.slice(eq + 1).trim() : '';
    if (!key || !value) {
      errors.push({ field: 'claims', problem: 'format' });
      break;
    }
    if (key in claims) {
      errors.push({ field: 'claims', problem: 'duplicate' });
      break;
    }
    if (hasControlOrHidden(key) || hasControlOrHidden(value)) {
      errors.push({ field: 'claims', problem: 'control' });
      break;
    }
    claims[key] = value;
  }

  const cidrs = parseCidrs(input.cidrs);
  const cp = cidrsProblem(cidrs);
  if (cp) errors.push({ field: 'cidrs', problem: cp });
  if (errors.length) return { errors };
  return {
    errors,
    request: {
      name: input.name.trim(),
      kind: input.kind,
      issuer: input.issuer.trim(),
      subject: input.subject.trim(),
      ...(input.owner.trim() ? { owner: input.owner.trim() } : {}),
      ...(input.description.trim() ? { description: input.description.trim() } : {}),
      ...(Object.keys(claims).length ? { claims } : {}),
      ...(cidrs.length ? { source_cidrs: cidrs } : {}),
    },
  };
}

/** Trạng thái cho phép thao tác (khớp openapi: suspend từ active/pending, resume chỉ khi đã từng duyệt). */
export const canSuspend = (w: Pick<Workload, 'status'>) => w.status === 'active' || w.status === 'pending';
export const canResume = (w: Pick<Workload, 'status'>) => w.status === 'suspended';
export const canDecide = (a: Pick<WorkloadAccess, 'status'>) => a.status === 'pending';
export const canRevokeAccess = (a: Pick<WorkloadAccess, 'status'>) => a.status === 'approved';

/** Tổng số mục quyền đang chờ duyệt trong một danh sách (huy hiệu trên trang). */
export function pendingTotal(items: readonly Pick<Workload, 'pending_access'>[]): number {
  return items.reduce((n, w) => n + (w.pending_access || 0), 0);
}

/** Digest là chuỗi hex; hiển thị rút gọn, đầy đủ vẫn nằm trong tiêu đề (title). */
export function shortDigest(digest: string | undefined): string {
  return digest ? digest.slice(0, 12) : '-';
}

// ---------- exec profile ----------

export interface ParamDraft {
  key: string;
  name: string;
  kind: 'enum' | 'regex';
  value: string;
}

export interface ExecDraft {
  description: string;
  shell: boolean;
  argv: string;
  pty: boolean;
  maxRuntime: string;
  params: ParamDraft[];
}

export type ExecProblem =
  | { kind: 'argvEmpty' }
  | { kind: 'argvPlaceholder'; name: string }
  | { kind: 'paramName'; name: string; problem: 'required' | 'duplicate' }
  | { kind: 'paramValue'; name: string }
  | { kind: 'maxRuntime' }
  | { kind: 'description' };

const PLACEHOLDER = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/** Tên tham số xuất hiện dạng `{name}` trong argv. */
export function placeholdersIn(argv: readonly string[]): string[] {
  const names = new Set<string>();
  for (const arg of argv) for (const m of arg.matchAll(PLACEHOLDER)) names.add(m[1]!);
  return [...names];
}

export function argvLines(text: string): string[] {
  return text.split('\n').map((s) => s.trim()).filter((s) => s !== '');
}

export function buildExecRequest(d: ExecDraft): { request?: ExecProfileRequest; errors: ExecProblem[] } {
  const errors: ExecProblem[] = [];
  const argv = d.shell ? null : argvLines(d.argv);
  if (argv !== null && argv.length === 0) errors.push({ kind: 'argvEmpty' });

  const params: Record<string, ExecParam> = {};
  const seen = new Set<string>();
  for (const p of d.params) {
    const name = p.name.trim();
    if (name === '') {
      errors.push({ kind: 'paramName', name: '', problem: 'required' });
      continue;
    }
    if (seen.has(name)) {
      errors.push({ kind: 'paramName', name, problem: 'duplicate' });
      continue;
    }
    seen.add(name);
    if (p.kind === 'enum') {
      const values = [...new Set(p.value.split(',').map((s) => s.trim()).filter(Boolean))];
      if (values.length === 0) errors.push({ kind: 'paramValue', name });
      else params[name] = { enum: values };
    } else {
      const re = p.value.trim();
      if (re === '') errors.push({ kind: 'paramValue', name });
      else params[name] = { regex: re };
    }
  }

  if (argv) {
    for (const ph of placeholdersIn(argv)) if (!seen.has(ph)) errors.push({ kind: 'argvPlaceholder', name: ph });
  }

  const maxRaw = Number(d.maxRuntime.trim());
  if (!Number.isInteger(maxRaw) || maxRaw < MAX_RUNTIME_MIN_SECONDS || maxRaw > MAX_RUNTIME_MAX_SECONDS) errors.push({ kind: 'maxRuntime' });
  if (hasControlOrHidden(d.description) || [...d.description.trim()].length > 500) errors.push({ kind: 'description' });

  if (errors.length) return { errors };
  return {
    errors,
    request: {
      argv,
      pty: d.pty,
      max_runtime_seconds: maxRaw,
      ...(d.description.trim() ? { description: d.description.trim() } : {}),
      ...(Object.keys(params).length ? { params } : {}),
    },
  };
}

/** Bản nháp từ một phiên bản có sẵn (để tạo phiên bản mới từ bản cũ). */
export function execDraftFrom(p: ExecProfile): ExecDraft {
  let n = 0;
  return {
    description: p.description ?? '',
    shell: p.argv === null,
    argv: (p.argv ?? []).join('\n'),
    pty: p.pty,
    maxRuntime: String(p.max_runtime_seconds),
    params: Object.entries(p.params).map(([name, v]) => ({
      key: `p${n++}`,
      name,
      kind: v.regex !== undefined ? 'regex' : 'enum',
      value: v.regex !== undefined ? v.regex : (v.enum ?? []).join(', '),
    })),
  };
}

export type BroadRegexReason = 'matchAll' | 'unbounded' | 'unanchored';

const MATCH_ALL = /^\^?\.[*+]\$?$/;
const UNBOUNDED = /\.[*+]|\\[SDW][*+]|\[\^[^\]]*\][*+]|\[\\s\\S\][*+]/;

/**
 * Cảnh báo regex quá rộng (kiểm tra cú pháp đơn giản, không thay thế kiểm tra của CA): khớp mọi chuỗi, có quantifier
 * không giới hạn trên lớp ký tự rộng, hoặc không neo đầu/cuối. Chỉ là cảnh báo để admin đọc kỹ.
 */
export function broadRegexReasons(regex: string): BroadRegexReason[] {
  const r = regex.trim();
  const out: BroadRegexReason[] = [];
  if (MATCH_ALL.test(r)) out.push('matchAll');
  else if (UNBOUNDED.test(r)) out.push('unbounded');
  if (!(r.startsWith('^') && r.endsWith('$'))) out.push('unanchored');
  return out;
}

/** Cảnh báo cho các tham số regex của một bản nháp (chỉ mục kiểu regex, bỏ qua tham số enum). */
export function draftRegexWarnings(params: readonly ParamDraft[]): { name: string; reasons: BroadRegexReason[] }[] {
  return params
    .filter((p) => p.kind === 'regex' && p.value.trim() !== '')
    .map((p) => ({ name: p.name.trim(), reasons: broadRegexReasons(p.value) }))
    .filter((x) => x.reasons.length > 0);
}

/** Số mục quyền đang dùng một phiên bản (mục "used_by"). */
export function usedByCount(p: Pick<ExecProfile, 'used_by'>): number {
  return p.used_by?.length ?? 0;
}

export function latestVersion(profiles: readonly ExecProfile[]): ExecProfile | undefined {
  return profiles.reduce<ExecProfile | undefined>((best, p) => (!best || p.version > best.version ? p : best), undefined);
}
