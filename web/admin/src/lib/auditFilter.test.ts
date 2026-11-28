import { describe, expect, it } from 'vitest';
import {
  ACTION_GROUPS,
  ACTION_LABELS,
  auditViewToParams,
  isoToLocalInput,
  localInputToISO,
  parseAuditView,
  resolveAuditFilter,
  validateAuditView,
} from './auditFilter';
import { buildQuery } from './query';

describe('buildQuery', () => {
  it('bỏ giá trị rỗng, lặp mảng, mã hóa ký tự đặc biệt', () => {
    expect(buildQuery({ a: '', b: undefined, c: 'x y', d: ['p', 'q'], e: 0, f: false })).toBe('?c=x+y&d=p&d=q&e=0&f=false');
    expect(buildQuery({})).toBe('');
  });
});

describe('audit view <-> URL', () => {
  it('mặc định là 24h', () => {
    expect(parseAuditView(new URLSearchParams('')).range).toBe('24h');
  });

  it('round-trip giữ nguyên bộ lọc', () => {
    const sp = new URLSearchParams('user=kien&action=ssh.&action=grant.&result=denied&server=sshd-1&range=7d');
    const v = parseAuditView(sp);
    expect(v).toMatchObject({ user: 'kien', action: ['ssh.', 'grant.'], result: 'denied', server: 'sshd-1', range: '7d' });
    expect(auditViewToParams(v).toString()).toBe('user=kien&server=sshd-1&action=ssh.&action=grant.&result=denied&range=7d');
  });

  it('không ghi range mặc định, bỏ result không hợp lệ', () => {
    const v = parseAuditView(new URLSearchParams('result=bogus&user=%20a%20'));
    expect(v.result).toBeUndefined();
    expect(v.user).toBe('a');
    expect(auditViewToParams(v).toString()).toBe('user=a');
  });

  it('from/to trên URL ngầm hiểu range=custom', () => {
    const v = parseAuditView(new URLSearchParams('from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z'));
    expect(v.range).toBe('custom');
    expect(auditViewToParams(v).get('from')).toBe('2026-01-01T00:00:00Z');
  });

  it('URL không bao giờ mang tham số token', () => {
    const v = parseAuditView(new URLSearchParams('access_token=secret&user=a'));
    expect(auditViewToParams(v).toString()).not.toContain('secret');
  });

  it('giới hạn 20 hành động', () => {
    const sp = new URLSearchParams();
    for (let i = 0; i < 30; i++) sp.append('action', `a${i}.`);
    expect(parseAuditView(sp).action).toHaveLength(20);
  });
});

describe('resolveAuditFilter', () => {
  const now = new Date('2026-11-26T12:00:00Z');
  it('24h => from = now - 24h, không có to', () => {
    const f = resolveAuditFilter({ range: '24h', user: 'kien' }, now);
    expect(f).toEqual({ user: 'kien', from: '2026-11-25T12:00:00.000Z' });
  });
  it('all => không giới hạn thời gian', () => {
    const f = resolveAuditFilter({ range: 'all', serial: '1' }, now);
    expect(f.from).toBeUndefined();
    expect(f.to).toBeUndefined();
  });
  it('custom => dùng from/to đã chọn', () => {
    const f = resolveAuditFilter({ range: 'custom', from: 'A', to: 'B' }, now);
    expect(f).toEqual({ from: 'A', to: 'B' });
  });
  it('bỏ from/to khi không phải custom', () => {
    const f = resolveAuditFilter({ range: '1h', from: 'A', to: 'B' }, now);
    expect(f.to).toBeUndefined();
    expect(f.from).toBe('2026-11-26T11:00:00.000Z');
  });
});

describe('validateAuditView', () => {
  it('from phải trước to', () => {
    expect(validateAuditView({ range: 'custom', from: '2026-01-02T00:00:00Z', to: '2026-01-01T00:00:00Z' })).toMatch(/sớm hơn/);
    expect(validateAuditView({ range: 'custom', from: '2026-01-01T00:00:00Z', to: '2026-01-02T00:00:00Z' })).toBeNull();
    expect(validateAuditView({ range: '24h' })).toBeNull();
  });
});

describe('datetime-local', () => {
  it('chuyển qua lại', () => {
    const iso = '2026-11-26T09:30:00.000Z';
    const local = isoToLocalInput(iso);
    expect(local).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
    expect(localInputToISO(local)).toBe(iso);
    expect(localInputToISO('')).toBe('');
    expect(isoToLocalInput(undefined)).toBe('');
  });
});

describe('nhãn action audit', () => {
  it('có nhãn tiếng Việt cho action cài node', () => {
    expect(ACTION_LABELS['install_session.create']).toBe('Tạo lệnh cài node');
    expect(ACTION_LABELS['install_session.consume']).toBeTruthy();
    expect(ACTION_GROUPS.some((g) => g.prefix === 'install_session.')).toBe(true);
    expect(ACTION_LABELS['node_client.rotate_secret']).toBe('Tạo lại secret của node');
    expect(ACTION_GROUPS.some((g) => g.prefix === 'node_client.')).toBe(true);
  });
  it('có nhãn cho xác nhận/gỡ xác nhận phần cứng thủ công, nằm trong nhóm lọc Thiết bị', () => {
    expect(ACTION_LABELS['host_allow.add']).toBeTruthy();
    expect(ACTION_LABELS['host_allow.remove']).toBeTruthy();
    expect(ACTION_GROUPS.some((g) => g.prefix === 'host_allow.')).toBe(true);
    expect(ACTION_LABELS['device.attest']).toBe('Xác nhận phần cứng thủ công');
    expect(ACTION_LABELS['device.unattest']).toBe('Gỡ xác nhận phần cứng thủ công');
    expect(ACTION_LABELS['device.attest_revoked_policy']).toBeTruthy();
    expect(ACTION_GROUPS.some((g) => g.prefix === 'device.')).toBe(true);
  });
});
