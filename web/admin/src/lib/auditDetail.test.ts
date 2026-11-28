import { describe, expect, it } from 'vitest';
import { auditDetailSummary } from './auditDetail';

describe('auditDetailSummary', () => {
  it('device.delete: ba trường chính', () => {
    expect(auditDetailSummary('device.delete', { previously_revoked: true, revoked_certs: 3, deleted_grants: 0 })).toEqual([
      { title: 'Đã thu hồi trước khi xoá', value: 'Có' },
      { title: 'Chứng chỉ bị thu hồi lúc xoá', value: '3' },
      { title: 'Quyền (grant) bị xoá theo', value: '0' },
    ]);
  });
  it('device.delete: bỏ trường thiếu/sai kiểu; không còn đọc post_delete_sweep_error (đã bỏ khỏi API)', () => {
    const r = auditDetailSummary('device.delete', { previously_revoked: 'x', revoked_certs: 1, post_delete_sweep_error: 'boom' });
    expect(r.map((i) => i.title)).toEqual(['Chứng chỉ bị thu hồi lúc xoá']);
  });
  it('bị từ chối (chỉ có reason) hoặc action khác => rỗng', () => {
    expect(auditDetailSummary('device.delete', { reason: 'own device' })).toEqual([]);
    expect(auditDetailSummary('device.revoke', { revoked_certs: 1 })).toEqual([]);
    expect(auditDetailSummary('device.delete', null)).toEqual([]);
  });

  it('host_allow.add: mẫu, nguồn, số server khớp, mẫu rộng', () => {
    expect(auditDetailSummary('host_allow.add', { pattern: '*.evg.internal', source: 'admin', matching_servers: 4, broad: true })).toEqual([
      { title: 'Mẫu', value: '*.evg.internal' },
      { title: 'Nguồn', value: 'admin' },
      { title: 'Server đang khớp mẫu', value: '4' },
      { title: 'Mẫu rộng', value: 'Có' },
    ]);
  });
  it('host_allow.remove: người thêm, server bị ảnh hưởng (danh sách tên)', () => {
    const r = auditDetailSummary('host_allow.remove', {
      pattern: '*.prod.evg.internal',
      source: 'admin',
      created_by: 'sub-1',
      created_by_username: 'kien',
      matching_servers: 2,
      affected_servers: 2,
      affected_server_names: ['web-1', 'web-2'],
    });
    expect(r).toContainEqual({ title: 'Người thêm mẫu', value: 'kien' });
    expect(r).toContainEqual({ title: 'Server không còn khớp mẫu nào', value: '2' });
    expect(r).toContainEqual({ title: 'Tên server bị ảnh hưởng', value: 'web-1, web-2' });
    expect(r.map((i) => i.title)).not.toContain('Mẫu rộng');
  });
  it('host_allow.*: lý do từ chối dịch sang tiếng Việt, lý do lạ giữ nguyên, danh sách rỗng bị bỏ', () => {
    expect(auditDetailSummary('host_allow.add', { reason: 'pattern exists', pattern: 'a.b' })).toContainEqual({ title: 'Lý do từ chối', value: 'Mẫu đã có' });
    expect(auditDetailSummary('host_allow.remove', { reason: 'something new' })).toEqual([{ title: 'Lý do từ chối', value: 'something new' }]);
    expect(auditDetailSummary('host_allow.remove', { affected_server_names: [] })).toEqual([]);
  });
  it('node_client.rotate_secret: pinned / pin_error', () => {
    expect(auditDetailSummary('node_client.rotate_secret', { node_client: 'n1', cancelled_install_sessions: 0, pinned: true })).toEqual([
      { title: 'Đã ghim danh tính node', value: 'Có' },
    ]);
    expect(auditDetailSummary('node_client.rotate_secret', { pin_error: 'keycloak 502' })).toEqual([
      { title: 'Lỗi ghim danh tính node (secret vẫn đã xoay)', value: 'keycloak 502' },
    ]);
    expect(auditDetailSummary('node_client.rotate_secret', { node_client: 'n1' })).toEqual([]);
  });
});
