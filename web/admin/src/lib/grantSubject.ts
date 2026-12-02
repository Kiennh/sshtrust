import type { DeviceStatus, Grant, SubjectType } from '../api/types';
import { shorten } from './format';
import { tKey } from '../i18n';

/** Nhãn ngắn (badge, câu văn): "Nhóm" và "Role" luôn khác nhau bằng chữ, không chỉ bằng màu. */
/** Nhãn ngắn (badge, câu văn): "Nhóm" và "Role" luôn khác nhau bằng chữ, không chỉ bằng màu. */
export function subjectTypeShort(type: SubjectType): string {
  return tKey(`grantSubject.typeShort.${type}`);
}

export function subjectTypeLabel(type: SubjectType): string {
  return tKey(`grantSubject.typeLabel.${type}`);
}

/** Chú thích dưới ô nhập chủ thể của form thêm quyền (chỉ group/role cần giải thích). */
export function subjectHint(type: SubjectType): string | undefined {
  if (type === 'group') return tKey('grantSubject.hintGroup');
  if (type === 'role') return tKey('grantSubject.hintRole');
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
  const typeLabel = subjectTypeLabel(g.subject_type);
  if (g.subject_type === 'user') {
    return { type: 'user', typeLabel, primary: g.subject, link: `/users/${encodeURIComponent(g.subject)}` };
  }
  if (g.subject_type === 'group' || g.subject_type === 'role') {
    return { type: g.subject_type, typeLabel, primary: g.subject };
  }
  // `everyone`: CA lưu và trả "everyone" nhưng vẫn chịu được subject rỗng (bản ghi/CA khác).
  if (g.subject_type === 'everyone') {
    return { type: 'everyone', typeLabel, primary: subjectTypeShort('everyone') };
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
  if (v.type === 'everyone') return tKey('grantSubject.everyoneText');
  if (v.type !== 'device') return `${subjectTypeShort(v.type).toLowerCase()} ${v.primary}`;
  return v.owner ? tKey('grantSubject.deviceTextOwner', { primary: v.primary, owner: v.owner }) : tKey('grantSubject.deviceText', { primary: v.primary });
}

/** Giải thích trạng thái thiết bị trong grant (tooltip/ghi chú); active không cần giải thích. */
export function deviceStatusNote(status: DeviceStatus | undefined): string | undefined {
  switch (status) {
    case 'pending':
      return tKey('grantSubject.pendingNote');
    case 'revoked':
      return tKey('grantSubject.revokedNote');
    case undefined:
      return tKey('grantSubject.missingNote');
    default:
      return undefined;
  }
}

/** Mệnh đề hậu quả của việc xóa grant, đúng theo loại chủ thể (CA thu hồi cert trong cùng transaction). */
export function deleteConsequence(g: Pick<Grant, 'subject_type' | 'subject' | 'device_name' | 'device_owner'>): string {
  switch (g.subject_type) {
    case 'user':
      return tKey('grantSubject.deleteUser', { subject: g.subject });
    case 'device': {
      const name = g.device_name?.trim() ? `${g.device_name.trim()} ` : '';
      return tKey('grantSubject.deleteDevice', { name, subject: g.subject });
    }
    case 'everyone':
      return tKey('grantSubject.deleteEveryone');
    case 'role':
      return tKey('grantSubject.deleteRole');
    default:
      return tKey('grantSubject.deleteGroup');
  }
}

/** Câu thứ hai của hộp xóa: ai không còn principal này khi xin cert mới. */
export function deleteFollowUp(type: SubjectType): string {
  if (type === 'everyone') return tKey('grantSubject.followEveryone');
  return type === 'device'
    ? tKey('grantSubject.followDevice')
    : tKey('grantSubject.followUser');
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
  if (subject.startsWith('role:')) return tKey('grantSubject.viaRole', { name: subject.slice('role:'.length) });
  if (subject === 'device') return subjectTypeLabel('device');
  if (subject === 'user') return subjectTypeLabel('user');
  if (subject === 'everyone') return tKey('grantSubject.viaEveryone');
  return subject;
}

/** Nhãn cột "Nguồn" ở trang người dùng (`UserGrant.via`), kể cả hậu tố nhóm server/tag (0.10.0). */
export function viaLabel(via: string): string {
  const { subject, target } = parseVia(via);
  const base = subjectViaLabel(subject);
  if (!target) return base;
  return target.kind === 'tag'
    ? tKey('grantSubject.viaTargetTag', { base, name: target.name })
    : tKey('grantSubject.viaTargetGroup', { base, name: target.name });
}
