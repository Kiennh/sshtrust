import { describe, expect, it } from 'vitest';
import { buildInstallCommand, buildUninstallCommand } from './installCommand';

const base = { publicUrl: 'https://ca.example.com:8443', nodeClient: 'node-web-01', serverName: 'web-01.prod' };

describe('buildInstallCommand', () => {
  it('dựng lệnh đúng định dạng', () => {
    const r = buildInstallCommand(base);
    expect(r).toEqual({
      ok: true,
      install:
        'curl -fsSL https://ca.example.com:8443/install.sh | sudo SSHTRUST_CLIENT_ID=node-web-01 SSHTRUST_SERVER=web-01.prod SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret bash',
      dryRun:
        'curl -fsSL https://ca.example.com:8443/install.sh | sudo SSHTRUST_CLIENT_ID=node-web-01 SSHTRUST_SERVER=web-01.prod SSHTRUST_CLIENT_SECRET_FILE=/etc/sshtrust/node-client-secret bash -s -- --dry-run',
      uninstall: 'curl -fsSL https://ca.example.com:8443/install.sh | sudo bash -s -- --uninstall',
    });
  });

  it('bỏ dấu / cuối của URL CA', () => {
    for (const publicUrl of ['https://ca.example.com/', 'https://ca.example.com///']) {
      const r = buildInstallCommand({ ...base, publicUrl });
      expect(r.ok && r.install.startsWith('curl -fsSL https://ca.example.com/install.sh | ')).toBe(true);
    }
  });

  it('giữ tiền tố đường dẫn của CA và cho đổi file secret', () => {
    const r = buildInstallCommand({ ...base, publicUrl: 'http://localhost:8443/ca/', secretFile: '/root/node.secret' });
    expect(r.ok && r.install).toContain('http://localhost:8443/ca/install.sh');
    expect(r.ok && r.install).toContain('SSHTRUST_CLIENT_SECRET_FILE=/root/node.secret');
  });

  it('từ chối ký tự nguy hiểm trong node_client và tên server', () => {
    for (const bad of ['a;b', 'a b', 'a$(id)', 'a`id`', "a'b", 'a"b', 'a\nb', 'a|b', 'a&b', 'a>b', 'a\\b', 'a$b', '']) {
      expect(buildInstallCommand({ ...base, nodeClient: bad }).ok, `node_client ${JSON.stringify(bad)}`).toBe(false);
      expect(buildInstallCommand({ ...base, serverName: bad }).ok, `server ${JSON.stringify(bad)}`).toBe(false);
    }
  });

  it('từ chối URL CA lạ', () => {
    for (const publicUrl of ['', 'ftp://ca.example.com', 'https://ca.example.com;rm -rf /', 'https://ca.example.com/$(id)', "https://ca'x", 'https://u:p@ca.example.com', 'https://ca.example.com/?a=1', 'https://ca.example.com\nx']) {
      expect(buildInstallCommand({ ...base, publicUrl }).ok, JSON.stringify(publicUrl)).toBe(false);
    }
  });

  it('từ chối đường dẫn file secret lạ', () => {
    for (const secretFile of ['relative/path', '/etc/a b', '/etc/$(id)', '/etc/../shadow', '/x;y']) {
      expect(buildInstallCommand({ ...base, secretFile }).ok, secretFile).toBe(false);
    }
  });

  it('thiếu node_client thì báo cần đặt node_client', () => {
    for (const nodeClient of ['', '   ']) {
      const r = buildInstallCommand({ ...base, nodeClient });
      expect(r.ok).toBe(false);
      expect(!r.ok && r.error).toMatch(/node_client/);
    }
  });

  it('thiếu public_url => lỗi gắn field url, không dùng URL khác', () => {
    const r = buildInstallCommand({ ...base, publicUrl: '' });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.field).toBe('url');
  });
});

describe('buildUninstallCommand', () => {
  it('dựng lệnh gỡ, bỏ / cuối, từ chối URL lạ', () => {
    expect(buildUninstallCommand('https://ca.example.com/')).toBe('curl -fsSL https://ca.example.com/install.sh | sudo bash -s -- --uninstall');
    expect(buildUninstallCommand('https://ca.example.com; rm -rf /')).toBeNull();
    expect(buildUninstallCommand('')).toBeNull();
  });
});
