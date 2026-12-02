import type { Server, ServerGroup, ServerRef } from '../api/types';

// Nhóm server và tag (API 0.10.0, docs/vi/dev/access.md). Phần này chỉ để báo sớm; CA kiểm tra lại và quyết định.

export const RE_GROUP_NAME = /^[a-z0-9][a-z0-9.-]{0,62}$/;
export const RE_TAG = /^[a-z0-9][a-z0-9-]{0,31}$/;
export const MAX_TAGS = 16;
export const MAX_GROUP_DESCRIPTION_BYTES = 1000;

export function validateGroupName(name: string): string | null {
  return RE_GROUP_NAME.test(name) ? null : 'Tên nhóm: chữ thường/số/dấu chấm/gạch ngang, bắt đầu bằng chữ hoặc số, tối đa 63 ký tự.';
}

export function validateGroupDescription(d: string): string | null {
  if (new TextEncoder().encode(d).length > MAX_GROUP_DESCRIPTION_BYTES) return 'Tối đa 1000 byte.';
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x08\x0b-\x1f\x7f]/.test(d)) return 'Không chứa ký tự điều khiển.';
  return null;
}

/** Tag: chữ thường/số/gạch ngang, phân biệt hoa thường (chữ hoa bị CA từ chối). Rỗng => null (không có gì để kiểm). */
export function validateTag(tag: string): string | null {
  if (RE_TAG.test(tag)) return null;
  return /[A-Z]/.test(tag)
    ? 'Tag phân biệt hoa thường: chỉ chữ thường, số và dấu gạch ngang.'
    : 'Tag: chữ thường/số/dấu gạch ngang, bắt đầu bằng chữ hoặc số, tối đa 32 ký tự.';
}

/** Thêm một tag vào tập hiện có: trả tập mới (đã sắp xếp, không trùng) hoặc lỗi tiếng Việt. */
export function addTag(current: readonly string[], raw: string): { tags: string[]; error?: string } {
  const tag = raw.trim();
  const err = validateTag(tag);
  if (err) return { tags: [...current], error: err };
  if (current.includes(tag)) return { tags: [...current], error: 'Server đã có tag này.' };
  if (current.length >= MAX_TAGS) return { tags: [...current], error: `Tối đa ${MAX_TAGS} tag mỗi server.` };
  return { tags: [...current, tag].sort() };
}

/** Tag THÊM MỚI và bị GỠ khi đổi từ `before` sang `after`. */
export function tagDiff(before: readonly string[], after: readonly string[]): { added: string[]; removed: string[] } {
  return {
    added: after.filter((t) => !before.includes(t)).sort(),
    removed: before.filter((t) => !after.includes(t)).sort(),
  };
}

/** Thêm ít nhất một tag mới = cấp quyền = thao tác nguy hiểm (cần đăng nhập gần đây); chỉ gỡ thì không. */
export function tagsAdded(before: readonly string[], after: readonly string[]): boolean {
  return tagDiff(before, after).added.length > 0;
}

/** Tên các nhóm chứa server (theo id, bỏ qua id không còn); nhóm chưa tải => rỗng. */
export function groupsOfServer(server: Pick<Server, 'server_group_ids'>, groups: readonly Pick<ServerGroup, 'id' | 'name'>[] | undefined): { id: string; name: string }[] {
  if (!groups) return [];
  const byId = new Map(groups.map((g) => [g.id, g]));
  return (server.server_group_ids ?? []).flatMap((id) => {
    const g = byId.get(id);
    return g ? [{ id: g.id, name: g.name }] : [];
  });
}

/** Server chưa là thành viên của nhóm (ứng viên để thêm), sắp theo tên; lọc theo chuỗi tìm (tên/hostname). */
export function addableServers(servers: readonly Server[], group: Pick<ServerGroup, 'servers'>, query = ''): Server[] {
  const members = new Set(group.servers.map((s) => s.id));
  const needle = query.trim().toLowerCase();
  return servers
    .filter((s) => !members.has(s.id) && (!needle || s.name.toLowerCase().includes(needle) || s.hostname.toLowerCase().includes(needle)))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/** Server `prod` trong một tập (thành viên mới có thể nhận quyền prod qua grant có tên: step-up MFA, khóa phần cứng). */
export function prodServers<T extends Pick<ServerRef, 'env' | 'name'>>(servers: readonly T[]): T[] {
  return servers.filter((s) => s.env === 'prod');
}

/** Hậu quả của việc xóa nhóm, nêu số grant bị xóa theo. */
export function describeGroupDelete(g: Pick<ServerGroup, 'name' | 'grants' | 'servers'>): string[] {
  return [
    `${g.grants} quyền (grant) nhắm nhóm này bị XÓA theo.`,
    `Mọi cert còn hạn mang principal <server>:<account> của ${g.servers.length} server thành viên theo các grant đó bị THU HỒI (đưa vào KRL); phạm vi theo chủ thể như khi xóa grant (grant nhóm/role/mọi người thu hồi cert của mọi người dùng).`,
    'Các server thành viên không bị xóa; quyền cấp trực tiếp cho server hoặc qua nhóm/tag khác không bị ảnh hưởng.',
    'Không hoàn tác được.',
  ];
}
