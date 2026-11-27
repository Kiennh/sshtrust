import { describe, expect, it } from 'vitest';
import type { Env, Grant } from '../api/types';
import { moreText, PENDING_GRANTS_SHOWN, summarizePendingGrants } from './pendingGrants';

let n = 0;
function grant(over: Partial<Grant> = {}): Grant {
  n++;
  return {
    id: `g${n}`,
    server_id: `s${n}`,
    server: `srv${n}`,
    account: 'deploy',
    principal: 'deploy',
    subject_type: 'device',
    subject: 'd'.repeat(32),
    expired: false,
    reason: '',
    created_by: 'admin',
    created_at: '2026-01-01T00:00:00Z',
    ...over,
  };
}

describe('summarizePendingGrants', () => {
  it('không có quyền: ghi chưa có quyền cấp riêng nào', () => {
    const s = summarizePendingGrants([], 0);
    expect(s.headline).toBe('Thiết bị này chưa có quyền cấp riêng nào.');
    expect(s.active).toBe(0);
    expect(s.items).toEqual([]);
    expect(s.risky).toBe(false);
    expect(s.notes).toEqual([]);
  });

  it('có quyền: tiêu đề nêu số lượng, liệt kê account:server', () => {
    const s = summarizePendingGrants([grant({ account: 'deploy', server: 'web1' }), grant({ account: 'ops', server: 'db1' })], 2);
    expect(s.headline).toBe('Thiết bị này đã có 2 quyền cấp riêng, sẽ có hiệu lực ngay khi duyệt:');
    expect(s.items.map((i) => i.text)).toEqual(['deploy:web1', 'ops:db1']);
    expect(s.more).toBe(0);
    expect(s.risky).toBe(false);
  });

  it('quyền hết hạn không tính, có ghi chú riêng; chỉ hết hạn => coi như không có quyền', () => {
    const s = summarizePendingGrants([grant(), grant({ expired: true }), grant({ expired: true })], 3);
    expect(s.active).toBe(1);
    expect(s.expired).toBe(2);
    expect(s.notes).toEqual(['2 quyền đã hết hạn nên không có hiệu lực (không tính ở trên).']);
    const only = summarizePendingGrants([grant({ expired: true })], 1);
    expect(only.headline).toBe('Thiết bị này chưa có quyền cấp riêng nào.');
    expect(only.notes).toHaveLength(1);
  });

  it('nhiều hơn mức hiển thị: cắt và báo "và M quyền khác"', () => {
    const gs = Array.from({ length: PENDING_GRANTS_SHOWN + 4 }, () => grant());
    const s = summarizePendingGrants(gs, gs.length);
    expect(s.items).toHaveLength(PENDING_GRANTS_SHOWN);
    expect(s.more).toBe(4);
    expect(s.active).toBe(PENDING_GRANTS_SHOWN + 4);
    expect(moreText(s.more)).toBe('và 4 quyền khác');
    expect(moreText(0)).toBe('');
  });

  it('account root => cảnh báo nổi bật', () => {
    const s = summarizePendingGrants([grant({ account: 'root' })], 1);
    expect(s.risky).toBe(true);
    expect(s.items[0]?.root).toBe(true);
    expect(s.riskWarnings).toEqual(['Có quyền vào account root: quyền cao nhất trên server.']);
  });

  it('server prod (tra theo server_id) => cảnh báo; không biết env thì không cảnh báo prod', () => {
    const g = grant({ server_id: 'sp', server: 'prodsrv' });
    const env = new Map<string, Env>([['sp', 'prod']]);
    const withEnv = summarizePendingGrants([g], 1, env);
    expect(withEnv.risky).toBe(true);
    expect(withEnv.items[0]?.prod).toBe(true);
    expect(withEnv.riskWarnings).toEqual(['Có quyền vào server môi trường PROD.']);
    const noEnv = summarizePendingGrants([g], 1);
    expect(noEnv.risky).toBe(false);
    expect(summarizePendingGrants([g], 1, new Map<string, Env>([['sp', 'dev']])).risky).toBe(false);
  });

  it('root hết hạn không gây cảnh báo', () => {
    const s = summarizePendingGrants([grant({ account: 'root', expired: true })], 1);
    expect(s.risky).toBe(false);
    expect(s.riskWarnings).toEqual([]);
  });

  it('tổng lớn hơn phần đã tải: nói "ít nhất" và ghi chú phần bị cắt', () => {
    const s = summarizePendingGrants([grant(), grant()], 130);
    expect(s.truncated).toBe(true);
    expect(s.headline).toContain('ít nhất 2 quyền');
    expect(s.notes[0]).toContain('tổng 130');
    expect(summarizePendingGrants([grant()], undefined).truncated).toBe(false);
  });
});
