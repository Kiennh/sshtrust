import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { AddServerGuideModal } from '../components/AddServerGuideModal';
import { NodePinnedBadge } from '../components/NodePinnedBadge';
import { ServerForm } from '../components/ServerForm';
import { Badge, Empty, EnvBadge, ErrorBox, Field, FilterCard, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import type { Server } from '../api/types';
import { useAsync } from '../lib/useAsync';

export function ServersPage() {
  const { api } = useAuth();
  const servers = useAsync(() => api.listServers(), [api]);
  const [q, setQ] = useState('');
  const [env, setEnv] = useState('');
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<{ server: Server; secret?: string } | null>(null);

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
      <PageHeader
        title="Servers"
        actions={
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            <Icon name="plus" />
            <span className="ms-1">Tạo server</span>
          </button>
        }
      />
      <FilterCard>
        <Field label="Tìm kiếm" className="col-md-8">
          <input type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder="tên, hostname, mô tả, account…" />
        </Field>
        <Field label="Môi trường" className="col-md-4">
          <select className="form-select" value={env} onChange={(e) => setEnv(e.target.value)}>
            <option value="">Tất cả</option>
            <option value="dev">dev</option>
            <option value="staging">staging</option>
            <option value="prod">prod</option>
          </select>
        </Field>
      </FilterCard>
      <ErrorBox message={servers.error} onRetry={servers.reload} />
      {servers.loading && !servers.data && <Loading />}
      {servers.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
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
                    {s.description && <div className="text-secondary small">{s.description}</div>}
                  </td>
                  <td>
                    {s.hostname}:{s.port}
                  </td>
                  <td>
                    <EnvBadge env={s.env} />
                  </td>
                  <td>
                    {s.accounts.length === 0 ? (
                      <span className="text-secondary">chưa có</span>
                    ) : (
                      s.accounts.map((a) => (
                        <Badge key={a} kind={a === 'root' ? 'bad' : undefined}>
                          {a}
                        </Badge>
                      ))
                    )}
                  </td>
                  <td>
                    {s.node_client ? (
                      <>
                        {s.node_client}
                        <NodePinnedBadge server={s} />
                      </>
                    ) : (
                      <span className="text-secondary">chưa gán</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <Empty>{servers.data.length === 0 ? 'Chưa có server nào.' : 'Không có server khớp bộ lọc.'}</Empty>}
        </TableWrap>
      )}
      {creating && (
        <ServerForm
          onClose={(s, _info, secret) => {
            setCreating(false);
            if (s) {
              setCreated({ server: s, secret });
              servers.reload();
            }
          }}
        />
      )}
      {created && <AddServerGuideModal server={created.server} nodeClientSecret={created.secret} onClose={() => setCreated(null)} />}
    </>
  );
}
