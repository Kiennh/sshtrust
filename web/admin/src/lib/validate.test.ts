import { describe, expect, it } from 'vitest';
import type { Grant, Server, SubjectType } from '../api/types';
import { buildMatrix } from './grantMatrix';
import { countCsvRecords } from './csv';
import { grantWarnings, serverToRequest, validateAccount, validateServerAddress, validateServerForm, validateSubject } from './validate';
import { loadConfig } from '../config';
import { safeReturnPath } from '../auth/AuthProvider';

describe('validate', () => {
  it('account theo regex của CA', () => {
    expect(validateAccount('ubuntu-dev', [])).toBeNull();
    expect(validateAccount('_svc', [])).toBeNull();
    expect(validateAccount('Root', [])).not.toBeNull();
    expect(validateAccount('1abc', [])).not.toBeNull();
    expect(validateAccount('a'.repeat(33), [])).not.toBeNull();
    expect(validateAccount('root', ['root'])).toMatch(/đã có/);
  });

  it('subject user/group', () => {
    expect(validateSubject('user', 'kien@evg.vn')).toBeNull();
    expect(validateSubject('user', 'Kien')).not.toBeNull();
    expect(validateSubject('group', 'dev-team')).toBeNull();
    expect(validateSubject('group', '/ssh/dev-team')).not.toBeNull();
    expect(validateSubject('group', '')).not.toBeNull();
    expect(validateSubject('role', 'ssh-ops')).toBeNull();
    expect(validateSubject('role', 'a.b_c-1')).toBeNull();
    expect(validateSubject('role', '')).not.toBeNull();
    expect(validateSubject('role', 'ssh:ops')).not.toBeNull();
    expect(validateSubject('role', '-x')).not.toBeNull();
    expect(validateSubject('role', 'a'.repeat(129))).not.toBeNull();
    expect(validateSubject('role', 'offline_access')).not.toBeNull();
    expect(validateSubject('role', 'uma_authorization')).not.toBeNull();
    expect(validateSubject('role', 'default-roles-evg-dev')).not.toBeNull();
    expect(validateSubject('role', 'default-rolesx')).toBeNull();
  });

  it('subject device: đúng 32 hex chữ thường', () => {
    expect(validateSubject('device', '0123456789abcdef0123456789abcdef')).toBeNull();
    expect(validateSubject('device', '0123456789ABCDEF0123456789ABCDEF')).toMatch(/32/);
    expect(validateSubject('device', '0123456789abcdef0123456789abcde')).not.toBeNull();
    expect(validateSubject('device', '0123456789abcdef0123456789abcdef0')).not.toBeNull();
    expect(validateSubject('device', 'g123456789abcdef0123456789abcdef')).not.toBeNull();
    expect(validateSubject('device', 'alice')).not.toBeNull();
    expect(validateSubject('device', '')).not.toBeNull();
  });

  const base = { name: 'sshd-1', hostname: 'host.example', address: '', port: '22', env: 'dev' as const, description: '', node_client: '' };
  it('form server', () => {
    expect(validateServerForm(base, true)).toEqual({});
    expect(validateServerForm({ ...base, name: 'Bad Name' }, true).name).toBeDefined();
    expect(validateServerForm({ ...base, name: 'Bad Name' }, false).name).toBeUndefined();
    expect(validateServerForm({ ...base, hostname: '*.example' }, true).hostname).toBeDefined();
    expect(validateServerForm({ ...base, hostname: '' }, true).hostname).toBeDefined();
    expect(validateServerForm({ ...base, port: '70000' }, true).port).toBeDefined();
    expect(validateServerForm({ ...base, port: '' }, true).port).toBeUndefined();
    expect(validateServerForm({ ...base, description: 'x'.repeat(1001) }, true).description).toBeDefined();
    expect(validateServerForm({ ...base, description: 'a\u0007b' }, true).description).toBeDefined();
    expect(validateServerForm({ ...base, description: 'a\nb\tc' }, true).description).toBeUndefined();
    expect(validateServerForm({ ...base, node_client: '-bad' }, true).node_client).toBeDefined();
  });

  it('cảnh báo cấp quyền prod/root', () => {
    expect(grantWarnings({ env: 'dev', name: 'a' }, 'ubuntu')).toEqual([]);
    expect(grantWarnings({ env: 'prod', name: 'a' }, 'ubuntu').map((w) => w.kind)).toEqual(['prod']);
    expect(grantWarnings({ env: 'dev', name: 'a' }, 'root').map((w) => w.kind)).toEqual(['root']);
    expect(grantWarnings({ env: 'prod', name: 'a' }, 'root')).toHaveLength(2);
    expect(grantWarnings(undefined, 'root')).toHaveLength(1);
  });

  it('serverToRequest giữ nguyên name và áp patch', () => {
    const s: Server = { id: 'i', name: 'n', hostname: 'h', port: 22, env: 'dev', description: '', accounts: ['a', 'b'], node_client: '', created_at: '', updated_at: '' };
    expect(serverToRequest(s, { accounts: ['a'] })).toEqual({ name: 'n', hostname: 'h', address: '', port: 22, env: 'dev', description: '', accounts: ['a'], node_client: '' });
  });

  it('serverToRequest giữ address khi đổi accounts (PUT thay thế toàn bộ)', () => {
    const s: Server = { id: 'i', name: 'n', hostname: 'h', address: '10.0.0.5', port: 22, env: 'dev', description: '', accounts: ['a'], node_client: '', created_at: '', updated_at: '' };
    expect(serverToRequest(s, { accounts: ['a', 'b'] }).address).toBe('10.0.0.5');
    expect(serverToRequest(s, { address: '' }).address).toBe('');
  });

  it('validateServerAddress: rỗng hợp lệ, chặn lỗi rõ ràng, để CA quyết định phần còn lại', () => {
    expect(validateServerAddress('')).toBeNull();
    expect(validateServerAddress('   ')).toBeNull();
    expect(validateServerAddress('10.0.0.5')).toBeNull();
    expect(validateServerAddress('srv1.internal')).toBeNull();
    expect(validateServerAddress('  srv1.internal  ')).toBeNull();
    expect(validateServerAddress('2001:db8::1')).toBeNull();
    expect(validateServerAddress('srv 1')).not.toBeNull();
    expect(validateServerAddress('srv,1')).not.toBeNull();
    expect(validateServerAddress('srv\t1')).not.toBeNull();
    expect(validateServerAddress('10.0.0.5:22')).toMatch(/port/);
    expect(validateServerAddress('srv:port')).toMatch(/port/);
    expect(validateServerAddress('*.internal')).not.toBeNull();
    expect(validateServerAddress('-x')).not.toBeNull();
    expect(validateServerAddress('a'.repeat(254))).not.toBeNull();
  });

  it('form server kiểm address và giữ lỗi theo trường address', () => {
    expect(validateServerForm({ ...base, address: '10.0.0.5' }, true)).toEqual({});
    expect(validateServerForm({ ...base, address: '10.0.0.5:22' }, true).address).toBeDefined();
    expect(validateServerForm({ ...base, address: 'a b' }, false).address).toBeDefined();
  });
});

describe('buildMatrix', () => {
  const g = (account: string, type: SubjectType, subject: string, expired = false, extra: Partial<Grant> = {}): Grant => ({
    id: `${account}${subject}`,
    server_id: 's',
    server: 'srv',
    account,
    principal: `srv:${account}`,
    subject_type: type,
    subject,
    expired,
    reason: '',
    created_by: 'x',
    created_at: '',
    ...extra,
  });
  it('hàng = account, cột = chủ thể (user trước group), ô trống khi chưa cấp', () => {
    const m = buildMatrix({ accounts: ['root', 'ubuntu'] }, [g('ubuntu', 'group', 'dev-team'), g('ubuntu', 'user', 'kien'), g('root', 'user', 'kien')]);
    expect(m.subjects.map((s) => s.key)).toEqual(['user:kien', 'group:dev-team']);
    expect(m.rows.map((r) => r.account)).toEqual(['root', 'ubuntu']);
    expect(m.rows[0]!.cells.map((c) => !!c)).toEqual([true, false]);
    expect(m.rows[1]!.cells.map((c) => !!c)).toEqual([true, true]);
  });
  it('cột thiết bị sau user và group, nhãn theo tên + chủ + trạng thái, sắp theo tên thiết bị', () => {
    const dev = (id: string, name: string, owner: string, status: 'active' | 'pending' = 'active') =>
      g('ubuntu', 'device', id, false, { device_name: name, device_owner: owner, device_status: status });
    const m = buildMatrix({ accounts: ['ubuntu'] }, [
      dev('b'.repeat(32), 'zeta', 'bob'),
      g('ubuntu', 'group', 'dev-team'),
      dev('a'.repeat(32), 'alpha', 'alice', 'pending'),
      g('ubuntu', 'user', 'kien'),
    ]);
    expect(m.subjects.map((s) => s.key)).toEqual(['user:kien', 'group:dev-team', `device:${'a'.repeat(32)}`, `device:${'b'.repeat(32)}`]);
    const first = m.subjects[2]!.view;
    expect(first).toMatchObject({ type: 'device', primary: 'alpha', owner: 'alice', status: 'pending' });
    expect(m.rows[0]!.cells.every(Boolean)).toBe(true);
  });
  it('hai thiết bị cùng tên là hai cột riêng (khóa theo ID)', () => {
    const m = buildMatrix({ accounts: ['ubuntu'] }, [
      g('ubuntu', 'device', 'a'.repeat(32), false, { device_name: 'laptop' }),
      g('ubuntu', 'device', 'b'.repeat(32), false, { device_name: 'laptop' }),
    ]);
    expect(m.subjects).toHaveLength(2);
  });
  it('vẫn hiện account có grant dù không còn trong server', () => {
    const m = buildMatrix({ accounts: [] }, [g('old', 'user', 'a')]);
    expect(m.rows.map((r) => r.account)).toEqual(['old']);
  });
});

describe('countCsvRecords', () => {
  it('chỉ có header => 0; có ô nhiều dòng trong dấu nháy', () => {
    expect(countCsvRecords('a,b\n')).toBe(0);
    expect(countCsvRecords('a,b\n1,2\n3,"x\ny"\n')).toBe(2);
    expect(countCsvRecords('a\r\n1\r\n2')).toBe(2);
    expect(countCsvRecords('')).toBe(0);
    expect(countCsvRecords('a\n"he said ""hi"""\n')).toBe(1);
  });
});

describe('loadConfig', () => {
  const ok = { VITE_CA_URL: 'http://localhost:8443/', VITE_OIDC_ISSUER: 'http://keycloak:8080/realms/x', VITE_OIDC_CLIENT_ID: 'sshtrust-admin' };
  it('đọc cấu hình, chuẩn hóa URL, mặc định nhóm admin', () => {
    expect(loadConfig(ok)).toEqual({ caUrl: 'http://localhost:8443', oidcIssuer: ok.VITE_OIDC_ISSUER, oidcClientId: 'sshtrust-admin', adminGroup: '/sshtrust/admins' });
    expect(loadConfig({ ...ok, VITE_ADMIN_GROUP: '/g' }).adminGroup).toBe('/g');
  });
  it('thiếu biến hoặc URL sai => lỗi', () => {
    expect(() => loadConfig({}, '')).toThrow(/VITE_CA_URL/);
    expect(() => loadConfig({ ...ok, VITE_CA_URL: 'ftp://x' })).toThrow(/http/);
    expect(() => loadConfig({ ...ok, VITE_OIDC_ISSUER: 'không-phải-url' })).toThrow(/URL/);
  });
});

describe('loadConfig: CA cùng origin', () => {
  const { VITE_CA_URL: _omit, ...noCa } = { VITE_CA_URL: '', VITE_OIDC_ISSUER: 'http://keycloak:8080/realms/x', VITE_OIDC_CLIENT_ID: 'sshtrust-admin' };
  it('VITE_CA_URL trống => dùng origin của trang', () => {
    expect(loadConfig(noCa, 'https://trust.example.com').caUrl).toBe('https://trust.example.com');
    expect(loadConfig({ ...noCa, VITE_CA_URL: '  ' }, 'https://trust.example.com').caUrl).toBe('https://trust.example.com');
  });
  it('đặt VITE_CA_URL thì ưu tiên giá trị đó', () => {
    expect(loadConfig({ ...noCa, VITE_CA_URL: 'http://ca.test/' }, 'https://x').caUrl).toBe('http://ca.test');
  });
});

describe('safeReturnPath', () => {
  it('chỉ nhận đường dẫn nội bộ', () => {
    expect(safeReturnPath('/audit?user=a')).toBe('/audit?user=a');
    expect(safeReturnPath('//evil.com')).toBe('/');
    expect(safeReturnPath('https://evil.com')).toBe('/');
    expect(safeReturnPath('/auth/callback')).toBe('/');
    expect(safeReturnPath(undefined)).toBe('/');
  });
});

import { suggestNodeClient } from './validate';
describe('suggestNodeClient', () => {
  it('gợi ý từ tên server', () => {
    expect(suggestNodeClient('web-01.prod')).toBe('sshtrust-node-web-01.prod');
    expect(suggestNodeClient('  db 1 ')).toBe('sshtrust-node-db-1');
    expect(suggestNodeClient('')).toBe('');
  });
});
