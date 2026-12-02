import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import type { ServerGroup } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog, RevokedCerts, type ConfirmOutcome } from '../components/ConfirmDialog';
import { ServerGroupFormDialog } from '../components/ServerGroupFormDialog';
import { Alert, Badge, Empty, EnvBadge, ErrorBox, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { describeGroupDelete } from '../lib/serverGroups';
import { useAsync } from '../lib/useAsync';

export function ServerGroupsPage() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const groups = useAsync(() => api.listServerGroups(), [api]);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<ServerGroup | null>(null);
  const [deleting, setDeleting] = useState<ServerGroup | null>(null);
  const [notice, setNotice] = useState<string | undefined>();

  return (
    <>
      <PageHeader
        title={t('pages.groups.title')}
        actions={
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            <Icon name="plus" />
            <span className="ms-1">{t('pages.groups.create')}</span>
          </button>
        }
      />
      <p className="text-secondary">
        {t('pages.groups.description')}
      </p>
      {notice && <Alert kind="ok">{notice}</Alert>}
      <ErrorBox message={groups.error} onRetry={groups.reload} />
      {groups.loading && !groups.data && <Loading />}
      {groups.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>{t('pages.groups.name')}</th>
                <th>{t('pages.groups.memberServers')}</th>
                <th>{t('pages.groups.grants')}</th>
                <th>{t('pages.groups.createdBy')}</th>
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
                      <span className="text-secondary">{t('pages.groups.noMembers')}</span>
                    ) : (
                      <>
                        <strong>{g.servers.length}</strong>{' '}
                        {g.servers.slice(0, 5).map((s) => (
                          <Link key={s.id} to={`/servers/${s.id}`} className="me-2">
                            {s.name} <EnvBadge env={s.env} />
                          </Link>
                        ))}
                        {g.servers.length > 5 && <span className="text-secondary">{t('pages.groups.otherMembers', { count: g.servers.length - 5 })}</span>}
                      </>
                    )}
                  </td>
                  <td>
                    {g.grants > 0 ? (
                      <Link to={`/grants?view=subject&target=server_group&group=${g.id}`}>{t('pages.groups.grantsCount', { count: g.grants })}</Link>
                    ) : (
                      <Badge>{t('pages.groups.noGrants')}</Badge>
                    )}
                  </td>
                  <td>{g.created_by}</td>
                  <td className="text-nowrap">
                    <button className="btn btn-sm" onClick={() => setEditing(g)}>
                      {t('pages.groups.rename')}
                    </button>{' '}
                    <button className="btn btn-sm btn-outline-danger" onClick={() => setDeleting(g)}>
                      {t('pages.groups.delete')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {groups.data.length === 0 && <Empty>{t('pages.groups.noGroups')}</Empty>}
        </TableWrap>
      )}
      {(creating || editing) && (
        <ServerGroupFormDialog
          group={editing ?? undefined}
          onClose={(saved) => {
            setCreating(false);
            setEditing(null);
            if (saved) {
              setNotice(t('pages.groups.saveNotice', { name: saved.name }));
              groups.reload();
            }
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title={t('pages.groups.deleteTitle', { name: deleting.name })}
          danger
          confirmText={deleting.name}
          confirmLabel={t('pages.groups.delete')}
          run={async () => {
            const r = await api.deleteServerGroup(deleting.id);
            const out: ConfirmOutcome = {
              outcome: true,
              kind: 'ok',
              node: (
                <>
                  {t('pages.groups.deleteResult', { name: deleting.name, count: r.deleted_grants })} <RevokedCerts n={r.revoked_certs} />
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
            {t('pages.groups.deleteConfirm', { name: deleting.name, count: deleting.servers.length })}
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
