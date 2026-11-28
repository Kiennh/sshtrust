import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { AddMembersDialog } from '../components/AddMembersDialog';
import { ConfirmDialog, RevokedCerts } from '../components/ConfirmDialog';
import { GrantSubject } from '../components/GrantSubject';
import { ServerGroupFormDialog } from '../components/ServerGroupFormDialog';
import { Alert, Badge, Crumbs, DataItem, Datagrid, Empty, EnvBadge, ErrorBox, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { ApiError } from '../api/client';
import type { ServerRef } from '../api/types';
import { fmtTime } from '../lib/format';
import { subjectView } from '../lib/grantSubject';
import { useAsync } from '../lib/useAsync';

export function ServerGroupDetailPage() {
  const { id = '' } = useParams();
  const { api } = useAuth();
  const group = useAsync(() => api.getServerGroup(id), [api, id]);
  const grants = useAsync(() => api.listGrants({ target_type: 'server_group', server_group_id: id }), [api, id]);
  const allServers = useAsync(() => api.listServers(), [api]);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState(false);
  const [removing, setRemoving] = useState<ServerRef | null>(null);
  const [notice, setNotice] = useState<string | undefined>();

  const g = group.data;
  if (group.error) return <ErrorBox message={group.error} onRetry={group.reload} />;
  if (!g) return <Loading />;

  const reloadAll = () => {
    group.reload();
    grants.reload();
  };

  return (
    <>
      <PageHeader
        pretitle={<Crumbs parent={{ to: '/server-groups', label: 'Nhóm server' }} current={g.name} />}
        title={g.name}
        actions={
          <>
            <button className="btn" onClick={() => setEditing(true)}>
              Đổi tên
            </button>
            <button className="btn btn-primary" disabled={!allServers.data} onClick={() => setAdding(true)}>
              <Icon name="plus" />
              <span className="ms-1">Thêm server</span>
            </button>
          </>
        }
      />
      {notice && <Alert kind="ok">{notice}</Alert>}
      <div className="card mb-3">
        <div className="card-body">
          <Datagrid>
            <DataItem title="Mô tả">{g.description || <span className="text-secondary">-</span>}</DataItem>
            <DataItem title="Server thành viên">{g.servers.length}</DataItem>
            <DataItem title="Quyền nhắm nhóm">{g.grants}</DataItem>
            <DataItem title="ID">
              <code>{g.id}</code>
            </DataItem>
            <DataItem title="Tạo bởi / lúc">
              {g.created_by} / {fmtTime(g.created_at)}
            </DataItem>
          </Datagrid>
        </div>
      </div>

      <h2 className="h3 mt-4 mb-3">Server thành viên</h2>
      <ErrorBox message={allServers.error} onRetry={allServers.reload} />
      <TableWrap>
        <table className={TABLE_CLASS}>
          <thead>
            <tr>
              <th>Server</th>
              <th>Môi trường</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {g.servers.map((s) => (
              <tr key={s.id}>
                <td>
                  <Link to={`/servers/${s.id}`}>{s.name}</Link>
                </td>
                <td>
                  <EnvBadge env={s.env} />
                </td>
                <td className="text-end">
                  <button className="btn btn-sm btn-outline-danger" onClick={() => setRemoving(s)}>
                    Bớt khỏi nhóm
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {g.servers.length === 0 && <Empty>Nhóm chưa có server nào.</Empty>}
      </TableWrap>

      <h2 className="h3 mt-4 mb-3">Quyền của nhóm</h2>
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {grants.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>Account</th>
                <th>Được cấp cho</th>
                <th>Hạn</th>
                <th>Lý do</th>
              </tr>
            </thead>
            <tbody>
              {grants.data.map((x) => (
                <tr key={x.id} className={x.expired ? 'dim' : undefined}>
                  <td>
                    <code>{x.account}</code> {x.account === 'root' && <Badge kind="bad">root</Badge>}
                  </td>
                  <td>
                    <GrantSubject view={subjectView(x)} />
                  </td>
                  <td>
                    {x.expires_at ? fmtTime(x.expires_at) : 'không hết hạn'} {x.expired && <Badge kind="bad">hết hạn</Badge>}
                  </td>
                  <td>{x.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {grants.data.length === 0 && <Empty>Chưa có quyền nào nhắm nhóm này.</Empty>}
        </TableWrap>
      )}
      <p>
        <Link to={`/grants?view=subject&target=server_group&group=${g.id}`}>Quản lý quyền của nhóm này</Link> (thêm quyền: mục tiêu "Nhóm server").
      </p>

      {adding && allServers.data && (
        <AddMembersDialog
          group={g}
          servers={allServers.data}
          onClose={(done) => {
            setAdding(false);
            if (done) reloadAll();
          }}
        />
      )}
      {editing && (
        <ServerGroupFormDialog
          group={g}
          onClose={(saved) => {
            setEditing(false);
            if (saved) {
              setNotice('Đã lưu thay đổi.');
              group.reload();
            }
          }}
        />
      )}
      {removing && (
        <ConfirmDialog
          title={`Bớt ${removing.name} khỏi nhóm ${g.name}`}
          danger
          confirmLabel="Bớt khỏi nhóm"
          run={async () => {
            const r = await api.removeServerGroupMember(g.id, removing.id);
            return <RevokedCerts n={r.revoked_certs} prefix={`Đã bớt ${removing.name} khỏi nhóm.`} />;
          }}
          describeError={(e) => (e instanceof ApiError && e.status === 404 ? 'Server không còn trong nhóm (có thể đã bị bớt hoặc nhóm đã xóa).' : undefined)}
          onClose={(done) => {
            setRemoving(null);
            if (done) reloadAll();
          }}
        >
          <p>
            Bớt server <strong>{removing.name}</strong> ({removing.env}) khỏi nhóm <strong>{g.name}</strong>.
          </p>
          <ul>
            <li>
              Server mất mọi quyền cấp qua nhóm này ({g.grants} quyền): cert còn hạn mang <code>{removing.name}:&lt;account&gt;</code> theo các quyền đó bị
              THU HỒI (đưa vào KRL); phạm vi theo chủ thể (quyền nhóm/role/mọi người thu hồi cert của mọi người dùng).
            </li>
            <li>Quyền cấp trực tiếp cho server hoặc qua nhóm/tag khác không bị ảnh hưởng.</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
