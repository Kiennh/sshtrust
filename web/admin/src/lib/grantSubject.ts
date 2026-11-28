import type { DeviceStatus, Grant, SubjectType } from '../api/types';
import { shorten } from './format';

/** Nhãn ngắn (badge, câu văn): "Nhóm" và "Role" luôn khác nhau bằng chữ, không chỉ bằng màu. */
export const SUBJECT_TYPE_SHORT: Record<SubjectType, string> = {
  user: 'Người dùng',
  group: 'Nhóm',
  role: 'Role',
  device: 'Thiết bị',
  everyone: 'Mọi người dùng',
};

export const SUBJECT_TYPE_LABELS: Record<SubjectType, string> = {
  user: 'người dùng',
  group: 'nhóm (group Keycloak)',
  role: 'role (realm role Keycloak)',
  device: 'thiết bị',
  everyone: 'mọi người dùng đã xác thực',
};

/** Chú thích dưới ô nhập chủ thể của form thêm quyền (chỉ group/role cần giải thích). */
export function subjectHint(type: SubjectType): string | undefined {
  if (type === 'group') return 'Chỉ ghi tên nhóm con ngay dưới /ssh/, ví dụ dev-team.';
  if (type === 'role') return 'Tên realm role, ví dụ ssh-ops; không dùng offline_access, uma_authorization, default-roles-*.';
  return undefined;
}

/** Cách hiển thị ô "Được cấp cho" của một grant. */
export interface SubjectView {
  type: SubjectType;
  typeLabel: string;
  /** Dòng chính: username, tên role, hoặc tên thiết bị (hay ID rút gọn khi không có tên). */
  primary: string;
  /** Chỉ device: username chủ thiết bị (nếu CA còn bản ghi). */
  owner?: string;
  /** Chỉ device: ID đầy đủ (để hiện rút gọn/tooltip). */
  deviceId?: string;
  /** Chỉ device: trạng thái; undefined = CA không còn bản ghi thiết bị. */
  status?: DeviceStatus;
  /** Đường dẫn trong portal (có route) hoặc undefined. */
  link?: string;
}

type SubjectFields = Pick<Grant, 'subject_type' | 'subject' | 'device_owner' | 'device_name' | 'device_status'>;

export function subjectView(g: SubjectFields): SubjectView {
  const typeLabel = SUBJECT_TYPE_LABELS[g.subject_type];
  if (g.subject_type === 'user') {
    return { type: 'user', typeLabel, primary: g.subject, link: `/users/${encodeURIComponent(g.subject)}` };
  }
  if (g.subject_type === 'group' || g.subject_type === 'role') {
    return { type: g.subject_type, typeLabel, primary: g.subject };
  }
  // `everyone`: CA lưu và trả "everyone" nhưng vẫn chịu được subject rỗng (bản ghi/CA khác).
  if (g.subject_type === 'everyone') {
    return { type: 'everyone', typeLabel, primary: SUBJECT_TYPE_SHORT.everyone };
  }
  return {
    type: 'device',
    typeLabel,
    primary: g.device_name?.trim() || shorten(g.subject, 10),
    owner: g.device_owner || undefined,
    deviceId: g.subject,
    status: g.device_status,
    // Trang Thiết bị lọc được theo chủ sở hữu; không có chủ thì không có đích để link.
    link: g.device_owner ? `/devices?owner=${encodeURIComponent(g.device_owner)}` : undefined,
  };
}

/** Nhãn một dòng (tooltip, tiêu đề cột ma trận, hộp xóa): "thiết bị laptop-a (chủ alice)", "người dùng bob"... */
export function subjectText(g: SubjectFields): string {
  return viewText(subjectView(g));
}

export function viewText(v: SubjectView): string {
  if (v.type === 'everyone') return 'mọi người dùng';
  if (v.type !== 'device') return `${SUBJECT_TYPE_SHORT[v.type].toLowerCase()} ${v.primary}`;
  return `thiết bị ${v.primary}${v.owner ? ` (chủ ${v.owner})` : ''}`;
}

/** Giải thích trạng thái thiết bị trong grant (tooltip/ghi chú); active không cần giải thích. */
export function deviceStatusNote(status: DeviceStatus | undefined): string | undefined {
  switch (status) {
    case 'pending':
      return 'Thiết bị đang chờ duyệt: quyền này chỉ có hiệu lực sau khi thiết bị được duyệt.';
    case 'revoked':
      return 'Thiết bị đã bị thu hồi: quyền này không còn cấp được cert.';
    case undefined:
      return 'Không còn bản ghi thiết bị này.';
    default:
      return undefined;
  }
}

/** Mệnh đề hậu quả của việc xóa grant, đúng theo loại chủ thể (CA thu hồi cert trong cùng transaction). */
export function deleteConsequence(g: Pick<Grant, 'subject_type' | 'subject' | 'device_name' | 'device_owner'>): string {
  switch (g.subject_type) {
    case 'user':
      return `Chỉ cert còn hạn của ${g.subject} mang principal này bị thu hồi.`;
    case 'device': {
      const name = g.device_name?.trim() ? `${g.device_name.trim()} ` : '';
      return `Chỉ cert còn hạn của thiết bị này (${name}ID ${g.subject}) mang principal này bị thu hồi (đưa vào KRL); cert của các thiết bị khác, kể cả cùng chủ, không bị ảnh hưởng.`;
    }
    case 'everyone':
      return 'Cert còn hạn mang principal này của MỌI người dùng (CA không biết cert đến từ grant nào) bị thu hồi (đưa vào KRL).';
    case 'role':
      return 'Cert còn hạn mang principal này của MỌI người dùng cấp từ quyền theo role (realm role Keycloak) bị thu hồi (đưa vào KRL).';
    default:
      return 'Cert còn hạn mang principal này của MỌI người dùng cấp từ quyền nhóm bị thu hồi (đưa vào KRL).';
  }
}

/** Câu thứ hai của hộp xóa: ai không còn principal này khi xin cert mới. */
export function deleteFollowUp(type: SubjectType): string {
  if (type === 'everyone') return 'Người dùng xin cert mới sẽ không còn principal này (trừ khi có quyền khác cùng principal, vd. cấp cho tên, nhóm hoặc role).';
  return type === 'device'
    ? 'Thiết bị này xin cert mới sẽ không còn principal này (trừ khi có quyền khác cùng principal, vd. cấp cho chủ, nhóm hoặc role).'
    : 'Người dùng xin cert mới sẽ không còn principal này (trừ khi có quyền khác cùng principal).';
}

/** `via` tách thành chủ thể và (0.10.0) mục tiêu nhóm/tag: `role:ops@tag:web` => { subject: 'role:ops', target: { kind: 'tag', name: 'web' } }. */
export interface ParsedVia {
  subject: string;
  target?: { kind: 'server_group' | 'tag'; name: string };
}

const VIA_SUFFIXES = [
  ['@server-group:', 'server_group'],
  ['@tag:', 'tag'],
] as const;

export function parseVia(via: string): ParsedVia {
  // Hậu tố nằm sau chủ thể (chủ thể không chứa '@': username có thể có '@' nhưng via chỉ ghi loại, không ghi username).
  for (const [marker, kind] of VIA_SUFFIXES) {
    const i = via.indexOf(marker);
    if (i >= 0) return { subject: via.slice(0, i), target: { kind, name: via.slice(i + marker.length) } };
  }
  return { subject: via };
}

function subjectViaLabel(subject: string): string {
  if (subject.startsWith('role:')) return `role ${subject.slice('role:'.length)}`;
  return subject === 'device' ? 'thiết bị' : subject === 'user' ? 'người dùng' : subject === 'everyone' ? 'mọi người dùng' : subject;
}

/** Nhãn cột "Nguồn" ở trang người dùng (`UserGrant.via`), kể cả hậu tố nhóm server/tag (0.10.0). */
export function viaLabel(via: string): string {
  const { subject, target } = parseVia(via);
  const base = subjectViaLabel(subject);
  if (!target) return base;
  return `${base} · ${target.kind === 'tag' ? 'tag' : 'nhóm server'} ${target.name}`;
}
