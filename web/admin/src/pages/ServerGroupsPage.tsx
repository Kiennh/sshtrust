import { useState } from 'react';
import { Link } from 'react-router-dom';
import type { ServerGroup } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog, RevokedCerts, type ConfirmOutcome } from '../components/ConfirmDialog';
import { ServerGroupFormDialog } from '../components/ServerGroupFormDialog';
import { Alert, Badge, Empty, EnvBadge, ErrorBox, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { describeGroupDelete } from '../lib/serverGroups';
import { useAsync } from '../lib/useAsync';

export function ServerGroupsPage() {
  const { api } = useAuth();
  const groups = useAsync(() => api.listServerGroups(), [api]);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<ServerGroup | null>(null);
  const [deleting, setDeleting] = useState<ServerGroup | null>(null);
  const [notice, setNotice] = useState<string | undefined>();

  return (
    <>
      <PageHeader
        title="Nhóm server"
        actions={
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            <Icon name="plus" />
            <span className="ms-1">Tạo nhóm</span>
          </button>
        }
      />
      <p className="text-secondary">
        Nhóm gom nhiều server để cấp quyền một lần (grant với mục tiêu "Nhóm server"). Quyền tính lúc xin chứng chỉ: thêm server vào nhóm là cấp quyền
        ngay; bớt server hoặc xóa nhóm là thu hồi.
      </p>
      {notice && <Alert kind="ok">{notice}</Alert>}
      <ErrorBox message={groups.error} onRetry={groups.reload} />
      {groups.loading && !groups.data && <Loading />}
      {groups.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>Tên</th>
                <th>Server thành viên</th>
                <th>Quyền</th>
                <th>Tạo bởi</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {groups.data.map((g) => (
                <tr key={g.id}>
                  <td>
                    <Link to={`/server-groups/${g.id}`}>{g.name}</Link>
                    {g.description && <div className="text-secondary small">{g.description}</div>}
                  </td>
                  <td>
                    {g.servers.length === 0 ? (
                      <span className="text-secondary">chưa có</span>
                    ) : (
                      <>
                        <strong>{g.servers.length}</strong>{' '}
                        {g.servers.slice(0, 5).map((s) => (
                          <Link key={s.id} to={`/servers/${s.id}`} className="me-2">
                            {s.name} <EnvBadge env={s.env} />
                          </Link>
                        ))}
                        {g.servers.length > 5 && <span className="text-secondary">và {g.servers.length - 5} server khác</span>}
                      </>
                    )}
                  </td>
                  <td>
                    {g.grants > 0 ? (
                      <Link to={`/grants?view=subject&target=server_group&group=${g.id}`}>{g.grants} quyền</Link>
                    ) : (
                      <Badge>chưa có quyền</Badge>
                    )}
                  </td>
                  <td>{g.created_by}</td>
                  <td className="text-nowrap">
                    <button className="btn btn-sm" onClick={() => setEditing(g)}>
                      Đổi tên
                    </button>{' '}
                    <button className="btn btn-sm btn-outline-danger" onClick={() => setDeleting(g)}>
                      Xóa
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {groups.data.length === 0 && <Empty>Chưa có nhóm server nào.</Empty>}
        </TableWrap>
      )}
      {(creating || editing) && (
        <ServerGroupFormDialog
          group={editing ?? undefined}
          onClose={(saved) => {
            setCreating(false);
            setEditing(null);
            if (saved) {
              setNotice(`Đã lưu nhóm ${saved.name}.`);
              groups.reload();
            }
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title={`Xóa nhóm ${deleting.name}`}
          danger
          confirmText={deleting.name}
          confirmLabel="Xóa nhóm"
          run={async () => {
            const r = await api.deleteServerGroup(deleting.id);
            const out: ConfirmOutcome = {
              outcome: true,
              kind: 'ok',
              node: (
                <>
                  Đã xóa nhóm {deleting.name} và {r.deleted_grants} quyền của nhóm. <RevokedCerts n={r.revoked_certs} />
                </>
              ),
            };
            return out;
          }}
          onClose={(done) => {
            setDeleting(null);
            if (done) groups.reload();
          }}
        >
          <p>
            Xóa nhóm server <strong>{deleting.name}</strong> ({deleting.servers.length} thành viên).
          </p>
          <ul>
            {describeGroupDelete(deleting).map((t) => (
              <li key={t}>{t}</li>
            ))}
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
