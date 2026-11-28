import { describe, expect, it } from 'vitest';
import type { Server, ServerGroup } from '../api/types';
import {
  MAX_TAGS,
  addTag,
  addableServers,
  describeGroupDelete,
  groupsOfServer,
  prodServers,
  tagDiff,
  tagsAdded,
  validateGroupDescription,
  validateGroupName,
  validateTag,
} from './serverGroups';

const srv = (id: string, name: string, extra: Partial<Server> = {}): Server => ({
  id,
  name,
  hostname: `${name}.example`,
  port: 22,
  env: 'dev',
  description: '',
  accounts: [],
  node_client: '',
  created_at: '',
  updated_at: '',
  ...extra,
});

describe('validateGroupName / validateGroupDescription', () => {
  it('tên nhóm theo pattern của CA', () => {
    for (const ok of ['web', 'web-prod', 'a.b', '0abc', 'a'.repeat(63)]) expect(validateGroupName(ok), ok).toBeNull();
    for (const bad of ['', 'Web', '-web', '.web', 'we b', 'a'.repeat(64), 'wéb']) expect(validateGroupName(bad), bad).not.toBeNull();
  });
  it('mô tả: tối đa 1000 byte, không ký tự điều khiển', () => {
    expect(validateGroupDescription('')).toBeNull();
    expect(validateGroupDescription('a'.repeat(1000))).toBeNull();
    expect(validateGroupDescription('a'.repeat(1001))).not.toBeNull();
    expect(validateGroupDescription('đ'.repeat(501))).not.toBeNull(); // 2 byte mỗi ký tự
    expect(validateGroupDescription('a\u0001b')).not.toBeNull();
  });
});

describe('validateTag', () => {
  it('chữ thường/số/gạch ngang, tối đa 32', () => {
    for (const ok of ['web', 'web-1', '1a', 'a'.repeat(32)]) expect(validateTag(ok), ok).toBeNull();
    for (const bad of ['', '-a', 'a_b', 'a.b', 'a b', 'a'.repeat(33)]) expect(validateTag(bad), bad).not.toBeNull();
  });
  it('chữ hoa bị từ chối kèm giải thích phân biệt hoa thường', () => {
    expect(validateTag('Web')).toContain('phân biệt hoa thường');
  });
});

describe('addTag', () => {
  it('thêm tag hợp lệ: cắt khoảng trắng, sắp xếp', () => {
    expect(addTag(['web'], ' db ')).toEqual({ tags: ['db', 'web'] });
  });
  it('trùng, sai định dạng, quá 16 tag: giữ nguyên và báo lỗi', () => {
    expect(addTag(['web'], 'web').error).toContain('đã có');
    expect(addTag(['web'], 'Web').error).toBeDefined();
    const full = Array.from({ length: MAX_TAGS }, (_, i) => `t${i}`);
    const r = addTag(full, 'extra');
    expect(r.error).toContain('16');
    expect(r.tags).toEqual(full);
  });
});

describe('tagDiff / tagsAdded', () => {
  it('chỉ gỡ tag không phải thao tác nguy hiểm; có thêm tag mới thì có', () => {
    expect(tagDiff(['a', 'b'], ['a'])).toEqual({ added: [], removed: ['b'] });
    expect(tagsAdded(['a', 'b'], ['a'])).toBe(false);
    expect(tagsAdded(['a'], ['a', 'b'])).toBe(true);
    expect(tagsAdded(['a', 'b'], ['b', 'c'])).toBe(true); // vừa gỡ vừa thêm: vẫn cần đăng nhập lại
    expect(tagsAdded([], [])).toBe(false);
    expect(tagsAdded(['a'], ['a'])).toBe(false);
  });
  it('kết quả sắp xếp', () => {
    expect(tagDiff([], ['z', 'a'])).toEqual({ added: ['a', 'z'], removed: [] });
  });
});

describe('groupsOfServer', () => {
  const groups = [
    { id: 'g1', name: 'web' },
    { id: 'g2', name: 'db' },
  ];
  it('tra tên theo id; bỏ id không còn; nhóm chưa tải => rỗng', () => {
    expect(groupsOfServer({ server_group_ids: ['g2', 'gx', 'g1'] }, groups)).toEqual([
      { id: 'g2', name: 'db' },
      { id: 'g1', name: 'web' },
    ]);
    expect(groupsOfServer({ server_group_ids: ['g1'] }, undefined)).toEqual([]);
    expect(groupsOfServer({}, groups)).toEqual([]);
  });
});

describe('addableServers / prodServers', () => {
  const all = [srv('1', 'zeta'), srv('2', 'alpha', { env: 'prod' }), srv('3', 'beta')];
  const group = { servers: [{ id: '3', name: 'beta', env: 'dev' as const }] };
  it('loại thành viên, sắp theo tên, lọc theo tên/hostname', () => {
    expect(addableServers(all, group).map((s) => s.name)).toEqual(['alpha', 'zeta']);
    expect(addableServers(all, group, 'ZET').map((s) => s.name)).toEqual(['zeta']);
    expect(addableServers(all, group, 'alpha.example').map((s) => s.name)).toEqual(['alpha']);
    expect(addableServers(all, group, 'beta')).toEqual([]);
  });
  it('prodServers', () => {
    expect(prodServers(all).map((s) => s.name)).toEqual(['alpha']);
  });
});

describe('describeGroupDelete', () => {
  it('nêu số grant bị xóa và việc thu hồi cert', () => {
    const g = { name: 'web', grants: 3, servers: [{ id: '1', name: 'a', env: 'dev' }] } as Pick<ServerGroup, 'name' | 'grants' | 'servers'>;
    const text = describeGroupDelete(g).join(' ');
    expect(text).toContain('3 quyền');
    expect(text).toContain('THU HỒI');
    expect(text).toContain('Không hoàn tác');
  });
});
