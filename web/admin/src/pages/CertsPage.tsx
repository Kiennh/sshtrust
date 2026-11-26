import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { Badge, Empty, ErrorBox, Loading, TableWrap } from '../components/ui';
import { fmtTime, shorten } from '../lib/format';
import { usePaged } from '../lib/useAsync';

export function CertsPage() {
  const { api } = useAuth();
  const [sp, setSp] = useSearchParams();
  const user = sp.get('user') ?? '';
  const server = sp.get('server') ?? '';
  const active = sp.get('active') === 'true';
  const [userDraft, setUserDraft] = useState(user);
  const [serverDraft, setServerDraft] = useState(server);

  const list = usePaged(
    async (cursor) => {
      const p = await api.listCerts({ user: user || undefined, server: server || undefined, active: active || undefined }, cursor);
      return { items: p.certs, next: p.next_cursor };
    },
    [api, user, server, active],
  );

  const apply = (next: { user: string; server: string; active: boolean }) => {
    const p = new URLSearchParams();
    if (next.user) p.set('user', next.user);
    if (next.server) p.set('server', next.server);
    if (next.active) p.set('active', 'true');
    setSp(p, { replace: true });
  };

  return (
    <>
      <div className="page-head">
        <h1>Chứng chỉ đã cấp</h1>
      </div>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          apply({ user: userDraft.trim(), server: serverDraft.trim(), active });
        }}
      >
        <label className="field">
          <span>Người dùng (chính xác)</span>
          <input value={userDraft} onChange={(e) => setUserDraft(e.target.value)} spellCheck={false} />
        </label>
        <label className="field">
          <span>Server (tên)</span>
          <input value={serverDraft} onChange={(e) => setServerDraft(e.target.value)} spellCheck={false} />
        </label>
        <label className="inline">
          <input type="checkbox" checked={active} onChange={(e) => apply({ user, server, active: e.target.checked })} /> Chỉ cert đang hiệu lực
        </label>
        <button className="btn">Lọc</button>
      </form>
      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && <Loading />}
      {!list.loading && (
        <TableWrap>
          <table>
            <thead>
              <tr>
                <th>Serial</th>
                <th>Người dùng</th>
                <th>Principals</th>
                <th>Hiệu lực</th>
                <th>Trạng thái</th>
                <th>Thiết bị / IP</th>
              </tr>
            </thead>
            <tbody>
              {list.items.map((c) => {
                const expired = Date.parse(c.valid_until) < Date.now();
                const u = c.user ?? c.key_id.split('@')[0] ?? '';
                return (
                  <tr key={c.serial}>
                    <td>
                      <Link to={`/audit?serial=${encodeURIComponent(c.serial)}&range=all`} title="Xem log của cert">
                        {c.serial}
                      </Link>
                    </td>
                    <td>
                      <Link to={`/users/${encodeURIComponent(u)}`}>{u}</Link>
                      <div className="muted small">cấp {fmtTime(c.created_at)}</div>
                    </td>
                    <td>
                      {c.principals.map((p) => (
                        <Badge key={p}>{p}</Badge>
                      ))}
                    </td>
                    <td>
                      {fmtTime(c.valid_after)}
                      <div className="muted small">đến {fmtTime(c.valid_until)}</div>
                    </td>
                    <td>
                      {c.revoked ? <Badge kind="bad">đã thu hồi</Badge> : expired ? <Badge>hết hạn</Badge> : <Badge kind="ok">hiệu lực</Badge>}
                    </td>
                    <td>
                      <Link to={`/audit?device_id=${encodeURIComponent(c.device_id)}&range=all`}>
                        <code>{shorten(c.device_id, 10)}</code>
                      </Link>
                      <div className="muted small">{c.remote_addr}</div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {list.items.length === 0 && <Empty>Không có chứng chỉ khớp bộ lọc.</Empty>}
        </TableWrap>
      )}
      {list.hasMore && (
        <button className="btn" disabled={list.loadingMore} onClick={list.loadMore}>
          {list.loadingMore ? 'Đang tải…' : 'Tải thêm'}
        </button>
      )}
    </>
  );
}
