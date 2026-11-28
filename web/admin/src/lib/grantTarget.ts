import type { Grant, GrantFilter, ServerGroup, SubjectType, TargetType } from '../api/types';
import { RE_ACCOUNT, grantWarnings, type GrantWarning } from './validate';
import { RE_TAG } from './serverGroups';

// Mục tiêu của grant (0.10.0): server | nhóm server | tag. Grant nhóm/tag có `server` và `principal` RỖNG.

export const TARGET_LABELS: Record<TargetType, string> = {
  server: 'Server',
  server_group: 'Nhóm server',
  tag: 'Tag',
};

export function targetTypeOf(g: Pick<Grant, 'target_type'>): TargetType {
  return g.target_type ?? 'server';
}

export interface TargetView {
  type: TargetType;
  typeLabel: string;
  /** Tên hiển thị: tên server, tên nhóm hiện tại (hoặc id rút gọn nếu CA không trả) hoặc tag. */
  name: string;
  /** Đường dẫn trong portal. */
  link?: string;
}

export function targetView(g: Pick<Grant, 'target_type' | 'server_id' | 'server' | 'server_group_id' | 'server_group' | 'tag'>): TargetView {
  const type = targetTypeOf(g);
  if (type === 'server_group') {
    return {
      type,
      typeLabel: TARGET_LABELS[type],
      name: g.server_group || g.server_group_id || '(nhóm đã xóa)',
      link: g.server_group_id ? `/server-groups/${g.server_group_id}` : undefined,
    };
  }
  if (type === 'tag') {
    const tag = g.tag ?? '';
    return { type, typeLabel: TARGET_LABELS[type], name: tag, link: tag ? `/servers?tag=${encodeURIComponent(tag)}` : undefined };
  }
  return { type, typeLabel: TARGET_LABELS[type], name: g.server, link: g.server_id ? `/servers/${g.server_id}` : undefined };
}

/** Một dòng: "server sshd-1", "nhóm server web", "tag web". */
export function targetText(g: Parameters<typeof targetView>[0]): string {
  const v = targetView(g);
  return `${v.type === 'server' ? 'server' : v.type === 'tag' ? 'tag' : 'nhóm server'} ${v.name}`;
}

/** Mô tả phạm vi principal của grant (dùng trong hộp xóa, thay cho `principal` vốn rỗng với grant nhóm/tag). */
export function principalScope(g: Pick<Grant, 'target_type' | 'principal' | 'account' | 'server' | 'server_group' | 'server_group_id' | 'tag' | 'server_id'>): string {
  if (targetTypeOf(g) === 'server') return g.principal;
  return `<server>:${g.account} của mọi server thuộc ${targetText(g)}`;
}

/** Hậu quả bổ sung khi xóa grant nhóm/tag: phạm vi theo mục tiêu (cộng với phạm vi theo chủ thể ở `deleteConsequence`). */
export function targetDeleteNote(g: Parameters<typeof targetView>[0] & Pick<Grant, 'account'>): string | undefined {
  const t = targetTypeOf(g);
  if (t === 'server') return undefined;
  return `Quyền này phủ MỌI server đang thuộc ${targetText(g)} có account ${g.account}: principal <server>:${g.account} của từng server đó đều mất (cert còn hạn bị thu hồi).`;
}

// ---- bộ lọc danh sách grant ----

/** Bộ lọc mục tiêu ở màn hình danh sách: '' = tất cả. */
export interface TargetChoice {
  type: TargetType | '';
  /** id nhóm (khi type=server_group; rỗng = mọi nhóm). */
  group: string;
  /** tag (khi type=tag; rỗng = mọi tag). */
  tag: string;
}

export const NO_TARGET: TargetChoice = { type: '', group: '', tag: '' };

const isTarget = (v: string | null): v is TargetType => v === 'server' || v === 'server_group' || v === 'tag';

/** Đọc `target`, `group`, `tag` từ URL; giá trị phụ không hợp lệ hoặc không thuộc loại đang chọn bị bỏ. */
export function parseTargetParams(sp: Pick<URLSearchParams, 'get'>): TargetChoice {
  const t = sp.get('target');
  if (!isTarget(t)) return NO_TARGET;
  const group = t === 'server_group' ? (sp.get('group') ?? '') : '';
  const tag = t === 'tag' ? (sp.get('tag') ?? '') : '';
  return { type: t, group: /^[0-9a-f]{32}$/.test(group) ? group : '', tag: RE_TAG.test(tag) ? tag : '' };
}

/** Tham số query string của bộ lọc mục tiêu (rỗng khi không lọc). */
export function targetParams(c: TargetChoice): Record<string, string> {
  if (!c.type) return {};
  return { target: c.type, ...(c.type === 'server_group' && c.group ? { group: c.group } : {}), ...(c.type === 'tag' && c.tag ? { tag: c.tag } : {}) };
}

/** Phần bộ lọc GET /v1/admin/grants cho mục tiêu. */
export function targetFilter(c: TargetChoice): GrantFilter {
  if (!c.type) return {};
  if (c.type === 'server_group') return { target_type: c.type, ...(c.group ? { server_group_id: c.group } : {}) };
  if (c.type === 'tag') return { target_type: c.type, ...(c.tag ? { tag: c.tag } : {}) };
  return { target_type: c.type };
}

export const targetKey = (c: TargetChoice) => `${c.type}|${c.group}|${c.tag}`;

// ---- form tạo grant ----

export interface TargetSelection {
  type: TargetType;
  serverId: string;
  groupId: string;
  tag: string;
}

/** Lỗi chọn mục tiêu của form (null = hợp lệ). */
export function targetSelectionError(sel: TargetSelection): string | null {
  switch (sel.type) {
    case 'server':
      return sel.serverId ? null : 'Chọn server.';
    case 'server_group':
      return sel.groupId ? null : 'Chọn nhóm server.';
    default:
      return RE_TAG.test(sel.tag) ? null : sel.tag ? 'Tag: chữ thường/số/dấu gạch ngang, bắt đầu bằng chữ hoặc số, tối đa 32 ký tự.' : 'Nhập tag.';
  }
}

/** Account của grant nhóm/tag không bắt buộc có sẵn trên server nào: chỉ kiểm định dạng. */
export function accountError(type: TargetType, account: string, serverAccounts: readonly string[] | undefined): string | null {
  if (type === 'server') return account && serverAccounts?.includes(account) ? null : 'Chọn account của server.';
  return RE_ACCOUNT.test(account) ? null : 'Account: bắt đầu bằng chữ thường hoặc _, gồm a-z 0-9 _ -, tối đa 32 ký tự.';
}

/** Các trường mục tiêu của GrantRequest (đúng một mục tiêu; CA trả 400 nếu gửi thừa). */
export function targetRequestFields(sel: TargetSelection): { target_type: TargetType; server_id?: string; server_group_id?: string; tag?: string } {
  if (sel.type === 'server_group') return { target_type: 'server_group', server_group_id: sel.groupId };
  if (sel.type === 'tag') return { target_type: 'tag', tag: sel.tag };
  return { target_type: 'server', server_id: sel.serverId };
}

/** Account có thể gợi ý cho grant nhóm: hợp account của các thành viên (chỉ gợi ý, không bắt buộc). */
export function groupAccountHints(group: Pick<ServerGroup, 'servers'> | undefined, allServers: readonly { id: string; accounts: string[] }[]): string[] {
  if (!group) return [];
  const ids = new Set(group.servers.map((s) => s.id));
  return [...new Set(allServers.filter((s) => ids.has(s.id)).flatMap((s) => s.accounts))].sort();
}

/** Chủ thể `everyone` (mọi người dùng đã xác thực): CA không bao giờ áp cho principal nhạy cảm. */
export const EVERYONE_WARNING =
  'Chủ thể "Mọi người dùng" cấp quyền cho MỌI người dùng đã xác thực, kể cả người mới. Quyền này KHÔNG áp dụng cho server prod, account root hay principal nhạy cảm (policy.sensitive; server staging vẫn nhận nếu không khớp policy.sensitive); những principal đó vẫn cần quyền cấp cho tên/nhóm/role. Nên đặt hạn và chỉ dùng cho account không đặc quyền.';

/**
 * Lỗi chặn sớm cho everyone (CA chặn lại bằng 400): account root; mục tiêu server là server prod.
 * Nhóm/tag chứa server prod thì được tạo nhưng policy bỏ qua grant này cho các principal prod.
 */
export function everyoneError(type: TargetType, account: string, serverEnv: string | undefined): string | null {
  if (account === 'root') return 'Không cấp account root cho "Mọi người dùng".';
  if (type === 'server' && serverEnv === 'prod') return 'Không cấp cho "Mọi người dùng" vào server prod.';
  return null;
}

/** Cảnh báo cần tick xác nhận: mọi cảnh báo trừ lời nhắc "mục tiêu động" (chỉ thông tin). */
export function needsAck(w: readonly GrantWarning[]): boolean {
  return w.some((x) => x.kind !== 'target');
}

/** Cảnh báo của form: prod/root như cũ cho server; mọi người dùng; nhóm/tag phủ nhiều server và tính động. */
export function formWarnings(
  type: TargetType,
  server: Parameters<typeof grantWarnings>[0],
  account: string,
  subjectType: SubjectType,
): GrantWarning[] {
  const w: GrantWarning[] = type === 'server' ? grantWarnings(server, account) : grantWarnings(undefined, account);
  if (type !== 'server') {
    w.push({
      kind: 'target',
      text: `Mục tiêu ${type === 'tag' ? 'tag' : 'nhóm server'} có hiệu lực động: server nào thuộc mục tiêu (kể cả server thêm vào sau này) và có account này đều được cấp. Server prod trong mục tiêu vẫn theo luật prod (step-up MFA, không cấp cho khóa phần mềm).`,
    });
  }
  if (subjectType === 'everyone') w.push({ kind: 'everyone', text: EVERYONE_WARNING });
  return w;
}
