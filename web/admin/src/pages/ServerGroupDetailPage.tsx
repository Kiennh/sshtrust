import { useState } from 'react';
import { useTranslation } from 'react-i18next';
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
  const { t } = useTranslation();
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
        pretitle={<Crumbs parent={{ to: '/server-groups', label: t('groupDetail.crumb') }} current={g.name} />}
        title={g.name}
        actions={
          <>
            <button className="btn" onClick={() => setEditing(true)}>
              {t('groupDetail.rename')}
            </button>
            <button className="btn btn-primary" disabled={!allServers.data} onClick={() => setAdding(true)}>
              <Icon name="plus" />
              <span className="ms-1">{t('groupDetail.addServer')}</span>
            </button>
          </>
        }
      />
      {notice && <Alert kind="ok">{notice}</Alert>}
      <div className="card mb-3">
        <div className="card-body">
          <Datagrid>
            <DataItem title={t('groupDetail.description')}>{g.description || <span className="text-secondary">-</span>}</DataItem>
            <DataItem title={t('groupDetail.memberServers')}>{g.servers.length}</DataItem>
            <DataItem title={t('groupDetail.targetedGrants')}>{g.grants}</DataItem>
            <DataItem title={t('groupDetail.id')}>
              <code>{g.id}</code>
            </DataItem>
            <DataItem title={t('groupDetail.createdAt')}>
              {g.created_by} / {fmtTime(g.created_at)}
            </DataItem>
          </Datagrid>
        </div>
      </div>

      <h2 className="h3 mt-4 mb-3">{t('groupDetail.membersTitle')}</h2>
      <ErrorBox message={allServers.error} onRetry={allServers.reload} />
      <TableWrap>
        <table className={TABLE_CLASS}>
          <thead>
            <tr>
              <th>{t('groupDetail.server')}</th>
              <th>{t('groupDetail.environment')}</th>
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
                    {t('groupDetail.remove')}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {g.servers.length === 0 && <Empty>{t('groupDetail.emptyServers')}</Empty>}
      </TableWrap>

      <h2 className="h3 mt-4 mb-3">{t('groupDetail.grantsTitle')}</h2>
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {grants.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>{t('groupDetail.account')}</th>
                <th>{t('groupDetail.grantedTo')}</th>
                <th>{t('groupDetail.expires')}</th>
                <th>{t('groupDetail.reason')}</th>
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
                    {x.expires_at ? fmtTime(x.expires_at) : t('groupDetail.never')} {x.expired && <Badge kind="bad">{t('groupDetail.expired')}</Badge>}
                  </td>
                  <td>{x.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {grants.data.length === 0 && <Empty>{t('groupDetail.emptyGrants')}</Empty>}
        </TableWrap>
      )}
      <p>
        <Link to={`/grants?view=subject&target=server_group&group=${g.id}`}>{t('groupDetail.manage')}</Link>{t('groupDetail.manageHint')}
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
              setNotice(t('groupDetail.saved'));
              group.reload();
            }
          }}
        />
      )}
      {removing && (
        <ConfirmDialog
          title={t('groupDetail.removeTitle', { server: removing.name, group: g.name })}
          danger
          confirmLabel={t('groupDetail.removeLabel')}
          run={async () => {
            const r = await api.removeServerGroupMember(g.id, removing.id);
            return <RevokedCerts n={r.revoked_certs} prefix={t('groupDetail.removeResult', { server: removing.name })} />;
          }}
          describeError={(e) => (e instanceof ApiError && e.status === 404 ? t('groupDetail.notInGroup') : undefined)}
          onClose={(done) => {
            setRemoving(null);
            if (done) reloadAll();
          }}
        >
          <p>{t('groupDetail.removePrompt', { server: removing.name, environment: removing.env, group: g.name })}</p>
          <ul>
            <li>{t('groupDetail.revokeRule', { count: g.grants, principal: `${removing.name}:<account>` })}</li>
            <li>{t('groupDetail.directRule')}</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
