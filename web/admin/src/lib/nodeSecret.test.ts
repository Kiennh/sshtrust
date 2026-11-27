import { describe, expect, it } from 'vitest';
import { canRotateNodeSecret, describeCancelledSessions } from './nodeSecret';

describe('canRotateNodeSecret', () => {
  it('chỉ khi CA bật node_client_provisioning và server có node_client', () => {
    expect(canRotateNodeSecret({ node_client_provisioning: true }, { node_client: 'sshtrust-node-a' })).toBe(true);
    expect(canRotateNodeSecret({ node_client_provisioning: false }, { node_client: 'sshtrust-node-a' })).toBe(false);
    expect(canRotateNodeSecret({ node_client_provisioning: true }, { node_client: '' })).toBe(false);
    expect(canRotateNodeSecret({ node_client_provisioning: true }, { node_client: '   ' })).toBe(false);
  });
  it('features chưa tải => không hiện', () => {
    expect(canRotateNodeSecret(undefined, { node_client: 'x' })).toBe(false);
    expect(canRotateNodeSecret(null, { node_client: 'x' })).toBe(false);
  });
});

describe('describeCancelledSessions', () => {
  it('nêu số phiên bị hủy', () => {
    expect(describeCancelledSessions({ cancelled_install_sessions: 3 })).toContain('3');
    expect(describeCancelledSessions({ cancelled_install_sessions: 0 })).toContain('Không có');
  });
});
