import { describe, expect, it } from 'vitest';
import { describeRevokedHostCerts, updateRevokesHostCerts } from './hostCerts';

describe('describeRevokedHostCerts', () => {
  it('nêu số host cert đã thu hồi', () => {
    expect(describeRevokedHostCerts(2)).toBe('Đã thu hồi 2 host certificate (KRL của Host CA).');
    expect(describeRevokedHostCerts(0)).toBe('Đã thu hồi 0 host certificate (KRL của Host CA).');
  });
  it('CA cũ không trả trường => không hiển thị', () => {
    expect(describeRevokedHostCerts(undefined)).toBeNull();
    expect(describeRevokedHostCerts(null)).toBeNull();
    expect(describeRevokedHostCerts(Number.NaN)).toBeNull();
  });
});

describe('updateRevokesHostCerts', () => {
  const cur = { hostname: 'web-1.prod.evg.internal', node_client: 'sshtrust-node-web-1' };
  it('đổi hostname (không phân biệt hoa thường, dấu chấm cuối) thì thu hồi; giữ nguyên thì không', () => {
    expect(updateRevokesHostCerts(cur, { hostname: 'web-2.prod.evg.internal', node_client: cur.node_client })).toBe(true);
    expect(updateRevokesHostCerts(cur, { hostname: 'WEB-1.prod.evg.internal.', node_client: cur.node_client })).toBe(false);
  });
  it('đổi hoặc bỏ node_client đang có thì thu hồi', () => {
    expect(updateRevokesHostCerts(cur, { hostname: cur.hostname, node_client: 'other' })).toBe(true);
    expect(updateRevokesHostCerts(cur, { hostname: cur.hostname, node_client: '' })).toBe(true);
  });
  it('server chưa có node_client mà gắn client mới thì không thu hồi gì', () => {
    const none = { hostname: cur.hostname, node_client: '' };
    expect(updateRevokesHostCerts(none, { hostname: cur.hostname, node_client: 'new' })).toBe(false);
  });
});
