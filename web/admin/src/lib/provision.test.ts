import { describe, expect, it } from 'vitest';
import { canProvision, describeClientRemoval } from './provision';

describe('canProvision', () => {
  it('cần tính năng bật và node_client khác rỗng', () => {
    expect(canProvision({ node_client_provisioning: true }, 'c1')).toBe(true);
    expect(canProvision({ node_client_provisioning: true }, '  ')).toBe(false);
    expect(canProvision({ node_client_provisioning: false }, 'c1')).toBe(false);
    expect(canProvision(undefined, 'c1')).toBe(false);
  });
});

describe('describeClientRemoval', () => {
  it('phân loại kết quả', () => {
    expect(describeClientRemoval({ revoked_certs: 0, node_client_removed: true })?.kind).toBe('ok');
    expect(describeClientRemoval({ revoked_certs: 0, node_client_removed: false, node_client_note: 'x' })).toEqual({ kind: 'warn', text: 'x' });
    expect(describeClientRemoval({ revoked_certs: 0, node_client_removed: false })).toBeNull();
  });
});
