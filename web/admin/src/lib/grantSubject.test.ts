import { describe, expect, it } from 'vitest';
import { deleteConsequence, deleteFollowUp, deviceStatusNote, SUBJECT_TYPE_SHORT, subjectHint, subjectText, subjectView, viaLabel } from './grantSubject';

const id = '0123456789abcdef0123456789abcdef';

describe('subjectView', () => {
  it('người dùng: link trang người dùng (mã hóa)', () => {
    expect(subjectView({ subject_type: 'user', subject: 'a@b.vn' })).toMatchObject({
      type: 'user',
      primary: 'a@b.vn',
      typeLabel: 'người dùng',
      link: '/users/a%40b.vn',
    });
  });
  it('nhóm: không có link', () => {
    const v = subjectView({ subject_type: 'group', subject: 'dev-team' });
    expect(v).toMatchObject({ type: 'group', primary: 'dev-team', typeLabel: 'nhóm (group Keycloak)' });
    expect(v.link).toBeUndefined();
  });
  it('role: nhãn riêng, khác nhóm, không có link', () => {
    const v = subjectView({ subject_type: 'role', subject: 'ssh-ops' });
    expect(v).toMatchObject({ type: 'role', primary: 'ssh-ops', typeLabel: 'role (realm role Keycloak)' });
    expect(v.link).toBeUndefined();
    expect(subjectText({ subject_type: 'role', subject: 'ssh-ops' })).toBe('role ssh-ops');
    expect(SUBJECT_TYPE_SHORT.role).not.toBe(SUBJECT_TYPE_SHORT.group);
    expect(deleteConsequence({ subject_type: 'role', subject: 'ssh-ops' })).toContain('role');
  });
  it('chú thích form theo loại', () => {
    expect(subjectHint('group')).toContain('/ssh/');
    expect(subjectHint('role')).toContain('default-roles-*');
    expect(subjectHint('user')).toBeUndefined();
  });
  it('thiết bị: tên + chủ + trạng thái, link lọc thiết bị theo chủ', () => {
    expect(subjectView({ subject_type: 'device', subject: id, device_name: 'MacBook', device_owner: 'alice', device_status: 'pending' })).toEqual({
      type: 'device',
      typeLabel: 'thiết bị',
      primary: 'MacBook',
      owner: 'alice',
      deviceId: id,
      status: 'pending',
      link: '/devices?owner=alice',
    });
  });
  it('thiết bị không còn bản ghi: dùng ID rút gọn, không link, không trạng thái', () => {
    const v = subjectView({ subject_type: 'device', subject: id });
    expect(v.primary).toBe('0123456789…');
    expect(v.owner).toBeUndefined();
    expect(v.status).toBeUndefined();
    expect(v.link).toBeUndefined();
  });
  it('tên thiết bị toàn khoảng trắng coi như không có', () => {
    expect(subjectView({ subject_type: 'device', subject: id, device_name: '  ' }).primary).toBe('0123456789…');
  });
});

describe('subjectText', () => {
  it('một dòng cho từng loại', () => {
    expect(subjectText({ subject_type: 'user', subject: 'bob' })).toBe('người dùng bob');
    expect(subjectText({ subject_type: 'group', subject: 'ops' })).toBe('nhóm ops');
    expect(subjectText({ subject_type: 'device', subject: id, device_name: 'Laptop', device_owner: 'alice' })).toBe('thiết bị Laptop (chủ alice)');
    expect(subjectText({ subject_type: 'device', subject: id, device_name: 'Laptop' })).toBe('thiết bị Laptop');
  });
});

describe('deviceStatusNote', () => {
  it('pending nêu rõ có hiệu lực khi được duyệt; active không cần ghi chú', () => {
    expect(deviceStatusNote('pending')).toContain('được duyệt');
    expect(deviceStatusNote('revoked')).toContain('thu hồi');
    expect(deviceStatusNote('active')).toBeUndefined();
    expect(deviceStatusNote(undefined)).toContain('bản ghi');
  });
});

describe('hậu quả khi xóa grant', () => {
  it('user: chỉ cert của user đó', () => {
    expect(deleteConsequence({ subject_type: 'user', subject: 'alice' })).toBe('Chỉ cert còn hạn của alice mang principal này bị thu hồi.');
  });
  it('nhóm: cert của mọi người dùng cấp từ quyền nhóm', () => {
    expect(deleteConsequence({ subject_type: 'group', subject: 'ops' })).toContain('MỌI người dùng');
  });
  it('thiết bị: chỉ cert của đúng thiết bị, không phải của người dùng/chủ', () => {
    const t = deleteConsequence({ subject_type: 'device', subject: id, device_name: 'Laptop' });
    expect(t).toContain('của thiết bị này');
    expect(t).toContain('Laptop');
    expect(t).toContain(id);
    expect(t).toContain('thiết bị khác');
    expect(t).not.toContain('MỌI');
  });
  it('câu tiếp theo theo loại', () => {
    expect(deleteFollowUp('device')).toContain('Thiết bị này');
    expect(deleteFollowUp('user')).toContain('Người dùng');
    expect(deleteFollowUp('group')).toContain('Người dùng');
  });
});

describe('viaLabel', () => {
  it('nhãn tiếng Việt của UserGrant.via', () => {
    expect(viaLabel('device')).toBe('thiết bị');
    expect(viaLabel('user')).toBe('người dùng');
    expect(viaLabel('role:ssh-ops')).toBe('role ssh-ops');
    expect(viaLabel('group:x')).toBe('group:x');
  });
});
