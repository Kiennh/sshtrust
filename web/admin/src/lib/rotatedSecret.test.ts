import { describe, expect, it } from 'vitest';
import { describeRotatedSecretPurgeFailed, rotatedSecretPurgeFailed } from './rotatedSecret';

const base = { node_client: 'sshtrust-node-web-1' };

describe('rotatedSecretPurgeFailed', () => {
  it('chỉ true khi cờ là true', () => {
    expect(rotatedSecretPurgeFailed({ rotated_secret_purge_failed: true })).toBe(true);
    expect(rotatedSecretPurgeFailed({ rotated_secret_purge_failed: false })).toBe(false);
    expect(rotatedSecretPurgeFailed({})).toBe(false);
  });
});

describe('describeRotatedSecretPurgeFailed', () => {
  it('cờ true => cảnh báo nêu tên client và hướng dẫn xóa tay / xoay lại', () => {
    const text = describeRotatedSecretPurgeFailed({ ...base, rotated_secret_purge_failed: true });
    expect(text).not.toBeNull();
    expect(text).toContain('KHÔNG xóa được rotated secret');
    expect(text).toContain('secret-rotation');
    expect(text).toContain('secret CŨ');
    expect(text).toContain(`Clients → ${base.node_client} → Credentials`);
    expect(text).toContain('Tạo lại secret');
  });

  it('cờ vắng hoặc false => không cảnh báo', () => {
    expect(describeRotatedSecretPurgeFailed(base)).toBeNull();
    expect(describeRotatedSecretPurgeFailed({ ...base, rotated_secret_purge_failed: false })).toBeNull();
  });
});
