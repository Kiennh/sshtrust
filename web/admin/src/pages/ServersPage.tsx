import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { ServerForm } from '../components/ServerForm';
import { Badge, Empty, EnvBadge, ErrorBox, Loading, TableWrap } from '../components/ui';
import { useAsync } from '../lib/useAsync';

export function ServersPage() {
  const { api } = useAuth();
  const servers = useAsync(() => api.listServers(), [api]);
  const [q, setQ] = useState('');
  const [env, setEnv] = useState('');
  const [creating, setCreating] = useState(false);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (servers.data ?? []).filter(
      (s) =>
        (!env || s.env === env) &&
        (!needle ||
          [s.name, s.hostname, s.description, s.node_client, ...s.accounts].some((x) => x.toLowerCase().includes(needle))),
    );
  }, [servers.data, q, env]);

  return (
    <>
      <div className="page-head">
        <h1>Servers</h1>
        <button className="btn btn-primary" onClick={() => setCreating(true)}>
          Tạo server
        </button>
      </div>
      <div className="filters">
        <label className="field grow">
          <span>Tìm kiếm</span>
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="tên, hostname, mô tả, account…" />
        </label>
        <label className="field">
          <span>Môi trường</span>
          <select value={env} onChange={(e) => setEnv(e.target.value)}>
            <option value="">Tất cả</option>
            <option value="dev">dev</option>
            <option value="staging">staging</option>
            <option value="prod">prod</option>
          </select>
        </label>
      </div>
      <ErrorBox message={servers.error} onRetry={servers.reload} />
      {servers.loading && !servers.data && <Loading />}
      {servers.data && (
        <TableWrap>
          <table>
            <thead>
              <tr>
                <th>Tên</th>
                <th>Hostname</th>
                <th>Môi trường</th>
                <th>Account</th>
                <th>Node client</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.id}>
                  <td>
                    <Link to={`/servers/${s.id}`}>{s.name}</Link>
                    {s.description && <div className="muted small">{s.description}</div>}
                  </td>
                  <td>
                    {s.hostname}:{s.port}
                  </td>
                  <td>
                    <EnvBadge env={s.env} />
                  </td>
                  <td>
                    {s.accounts.length === 0 ? (
                      <span className="muted">chưa có</span>
                    ) : (
                      s.accounts.map((a) => (
                        <Badge key={a} kind={a === 'root' ? 'bad' : undefined}>
                          {a}
                        </Badge>
                      ))
                    )}
                  </td>
                  <td>{s.node_client || <span className="muted">chưa gán</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <Empty>{servers.data.length === 0 ? 'Chưa có server nào.' : 'Không có server khớp bộ lọc.'}</Empty>}
        </TableWrap>
      )}
      {creating && (
        <ServerForm
          onClose={(created) => {
            setCreating(false);
            if (created) servers.reload();
          }}
        />
      )}
    </>
  );
}
