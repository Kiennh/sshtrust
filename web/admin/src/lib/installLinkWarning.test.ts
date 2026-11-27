import { describe, expect, it } from 'vitest';
import { installLinkWarning } from './installLinkWarning';

const text = (w: ReturnType<typeof installLinkWarning>) => [w.headline, ...w.points, w.suspicion].join('\n');

describe('installLinkWarning', () => {
  it('nêu secret đang dùng, cấm chat/email/ticket có xem trước và chỉ dán vào terminal', () => {
    const t = text(installLinkWarning({ node_client_provisioning: true }, { node_client: 'sshtrust-node-a' }));
    expect(t).toContain('secret đang dùng');
    expect(t).toContain('KHÔNG dán');
    for (const w of ['chat', 'email', 'ticket', 'Slack', 'Teams', 'Zalo', 'xem trước']) expect(t).toContain(w);
    expect(t).toContain('terminal của server đích');
  });

  it('nhắc nút "Tạo lại secret" khi nút đó hiện (CA bật tự quản lý client và server có node_client)', () => {
    const w = installLinkWarning({ node_client_provisioning: true }, { node_client: 'sshtrust-node-a' });
    expect(w.suspicion).toContain('"Tạo lại secret"');
  });

  it('không nhắc nút khi nút không hiện, vẫn có hướng xử lý khác', () => {
    for (const [f, s] of [
      [{ node_client_provisioning: false }, { node_client: 'x' }],
      [{ node_client_provisioning: true }, { node_client: '  ' }],
      [null, { node_client: 'x' }],
      [undefined, { node_client: 'x' }],
    ] as const) {
      const w = installLinkWarning(f, s);
      expect(w.suspicion).not.toContain('Tạo lại secret');
      expect(w.suspicion).toContain('coi như secret đã lộ');
    }
  });

  it('không nói phiên chỉ "mất hiệu lực": secret vẫn dùng được sau khi phiên bị mở', () => {
    const t = text(installLinkWarning({ node_client_provisioning: true }, { node_client: 'x' }));
    expect(t).not.toContain('không hỏng');
    expect(t).not.toContain('không ảnh hưởng');
  });
});
