import { describe, expect, it } from 'vitest';
import { messageFor } from '../api/client';
import i18n, { changeLanguage } from '../i18n';
import { nodeClientHints } from './nodeClientHints';

// CA (internal/server/nodeclient.go) ghi orphaned/rollback_failed cho lỗi tạo node client; portal phải nói lại hướng dẫn đó.
const p = (orphaned: boolean, rollbackFailed: boolean) => ({
  node_client: 'node-web-1',
  server: 'web-1',
  orphaned: String(orphaned),
  rollback_failed: String(rollbackFailed),
});

describe('nodeClientHints: hướng dẫn theo params orphaned / rollback_failed', () => {
  it('rollback thất bại: bảo xóa server; không nói "chưa được tạo"', () => {
    const msg = messageFor(502, { code: 'node_client_create_failed', params: p(false, true) });
    expect(msg).toContain('Không hoàn tác được server web-1 vừa tạo');
    expect(msg).toContain('hãy xóa server này rồi thử lại');
    expect(msg).not.toContain('Server chưa được tạo');
    expect(msg).not.toContain('xóa thủ công');
  });

  it('rollback thành công: server chưa được tạo', () => {
    const msg = messageFor(502, { code: 'node_client_create_failed', params: p(false, false) });
    expect(msg).toContain('Server chưa được tạo.');
    expect(msg).not.toContain('hoàn tác');
  });

  it('có thể còn client sót lại: nêu tên client và yêu cầu xóa tay, cộng với hướng dẫn rollback', () => {
    const msg = messageFor(502, { code: 'node_client_create_failed', params: p(true, true) });
    expect(msg).toContain('Client node-web-1 có thể còn sót lại trên Keycloak');
    expect(msg).toContain('Không hoàn tác được server web-1');
  });

  it('keycloak_client_exists (409) cũng có hướng dẫn', () => {
    const msg = messageFor(409, { code: 'keycloak_client_exists', params: p(false, false) });
    expect(msg).toContain('Keycloak đã có client này');
    expect(msg).toContain('Server chưa được tạo.');
  });

  it('keycloak_token_rejected (502) có hướng dẫn khi CA gửi params', () => {
    const msg = messageFor(502, { code: 'keycloak_token_rejected', params: p(true, false) });
    expect(msg).toContain('Keycloak không chấp nhận token');
    expect(msg).toContain('Server chưa được tạo.');
    expect(msg).toContain('Client node-web-1');
  });

  it('CA không gửi params (hoặc mã khác): thông điệp không đổi', () => {
    expect(messageFor(502, { code: 'keycloak_token_rejected' })).toBe(i18n.t('errors.keycloak_token_rejected'));
    expect(messageFor(409, { code: 'server_exists', params: { name: 'web-1', ...p(true, true) } })).toBe(i18n.t('errors.server_exists', { name: 'web-1' }));
    expect(nodeClientHints('server_exists', p(true, true))).toEqual([]);
  });

  it('giá trị không phải "true"/"false" không kích hoạt câu nào', () => {
    expect(nodeClientHints('node_client_create_failed', { orphaned: 'yes', rollback_failed: '1' })).toEqual([]);
  });

  it('tên server lạ được giữ nguyên như văn bản (không phải markup)', () => {
    const msg = messageFor(502, { code: 'node_client_create_failed', params: { ...p(false, true), server: '<b>web</b>' } });
    expect(msg).toContain('server <b>web</b> vừa tạo');
  });

  it('tiếng Anh: đúng nội dung và không còn placeholder', async () => {
    await changeLanguage('en');
    try {
      const msg = messageFor(502, { code: 'node_client_create_failed', params: p(true, true) });
      expect(msg).toContain('may still exist in Keycloak');
      expect(msg).toContain('could not be rolled back');
      expect(msg).not.toContain('{{');
      expect(messageFor(502, { code: 'node_client_create_failed', params: p(false, false) })).toContain('The server was not created.');
    } finally {
      await changeLanguage('vi');
    }
  });
});
