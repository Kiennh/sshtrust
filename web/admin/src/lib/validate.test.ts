import { describe, expect, it } from 'vitest';
import type { Grant, Server } from '../api/types';
import { buildMatrix } from './grantMatrix';
import { countCsvRecords } from './csv';
import { grantWarnings, serverToRequest, validateAccount, validateServerForm, validateSubject } from './validate';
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
  });

  const base = { name: 'sshd-1', hostname: 'host.example', port: '22', env: 'dev' as const, description: '', node_client: '' };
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
    expect(serverToRequest(s, { accounts: ['a'] })).toEqual({ name: 'n', hostname: 'h', port: 22, env: 'dev', description: '', accounts: ['a'], node_client: '' });
  });
});

describe('buildMatrix', () => {
  const g = (account: string, type: 'user' | 'group', subject: string, expired = false): Grant => ({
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
  });
  it('hàng = account, cột = chủ thể (user trước group), ô trống khi chưa cấp', () => {
    const m = buildMatrix({ accounts: ['root', 'ubuntu'] }, [g('ubuntu', 'group', 'dev-team'), g('ubuntu', 'user', 'kien'), g('root', 'user', 'kien')]);
    expect(m.subjects.map((s) => s.key)).toEqual(['user:kien', 'group:dev-team']);
    expect(m.rows.map((r) => r.account)).toEqual(['root', 'ubuntu']);
    expect(m.rows[0]!.cells.map((c) => !!c)).toEqual([true, false]);
    expect(m.rows[1]!.cells.map((c) => !!c)).toEqual([true, true]);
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
    expect(() => loadConfig({})).toThrow(/VITE_CA_URL/);
    expect(() => loadConfig({ ...ok, VITE_CA_URL: 'ftp://x' })).toThrow(/http/);
    expect(() => loadConfig({ ...ok, VITE_OIDC_ISSUER: 'không-phải-url' })).toThrow(/URL/);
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
