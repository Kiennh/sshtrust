import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Alert, Badge, Crumbs, Empty, EnvBadge, ErrorBox, Field, FilterCard, Loading, PageHeader, StatusBadge, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime, shorten } from '../lib/format';
import { viaLabel } from '../lib/grantSubject';
import { useAsync } from '../lib/useAsync';
import type { Device } from '../api/types';
import { DeviceKeyCell } from '../components/DeviceKeyCell';
import { useFeatures } from '../auth/useFeatures';
import { DeviceActions } from './DevicesPage';

export function UsersPage() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const users = useAsync(() => api.listUsers(), [api]);
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const n = q.trim().toLowerCase();
    return (users.data ?? []).filter((u) => !n || u.username.toLowerCase().includes(n) || u.sub.toLowerCase().includes(n));
  }, [users.data, q]);
  return (
    <>
      <PageHeader title={t('pages.users.title')} />
      <Alert>
        {t('pages.users.accessDescription')}
      </Alert>
      <FilterCard>
        <Field label={t('portal.search')} className="col-12">
          <input type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('pages.users.searchPlaceholder')} />
        </Field>
      </FilterCard>
      <ErrorBox message={users.error} onRetry={users.reload} />
      {users.loading && !users.data && <Loading />}
      {users.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>{t('pages.users.username')}</th>
                <th>{t('pages.users.subject')}</th>
                <th>{t('pages.users.devices')}</th>
                <th>{t('pages.users.lastSeen')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((u) => (
                <tr key={u.sub}>
                  <td>
                    <Link to={`/users/${encodeURIComponent(u.username)}`}>{u.username}</Link>
                  </td>
                  <td title={u.sub}>
                    <code>{shorten(u.sub, 10)}</code>
                  </td>
                  <td>
                    {u.active_devices} / {u.devices}
                  </td>
                  <td>{fmtTime(u.last_seen_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <Empty>{t('pages.users.noUsers')}</Empty>}
        </TableWrap>
      )}
    </>
  );
}

export function UserDetailPage() {
  const { t } = useTranslation();
  const { username = '' } = useParams();
  const { api } = useAuth();
  const access = useAsync(() => api.userAccess(username), [api, username]);
  const devices = useAsync(() => api.listDevices({ owner: username }), [api, username]);
  const [revoking, setRevoking] = useState(false);

  const a = access.data;
  const reloadAll = () => {
    access.reload();
    devices.reload();
  };

  return (
    <>
      <PageHeader
        pretitle={<Crumbs parent={{ to: '/users', label: t('pages.users.title') }} current={username} />}
        title={username}
        actions={
          <>
            <Link className="btn" to={`/audit?user=${encodeURIComponent(username)}`}>
              {t('pages.users.accessLog')}
            </Link>
            <Link className="btn" to={`/certs?user=${encodeURIComponent(username)}`}>
              {t('pages.users.allCerts')}
            </Link>
            <button className="btn btn-outline-danger" disabled={!a || a.subs.length === 0} onClick={() => setRevoking(true)}>
              {t('pages.users.revoke')}
            </button>
          </>
        }
      />
      <Alert>
        {t('pages.users.accessDescription')}
      </Alert>
      <ErrorBox message={access.error} onRetry={access.reload} />
      {access.loading && !a && <Loading />}
      {a && (
        <>
          <p className="text-secondary small">
            {t('pages.users.subject')}: {a.subs.length ? a.subs.map((s) => <code key={s}>{s} </code>) : t('pages.users.unknownSub')}
          </p>
          <h2 className="h3 mt-4 mb-3">{t('pages.users.directGrants')}</h2>
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>{t('portal.server')}</th>
                  <th>{t('portal.account')}</th>
                  <th>Principal</th>
                  <th>{t('portal.createdBy')}</th>
                  <th>{t('portal.time')}</th>
                  <th>{t('portal.details')}</th>
                </tr>
              </thead>
              <tbody>
                {a.grants.map((g) => (
                  <tr key={g.grant_id} className={g.expired ? 'dim' : undefined}>
                    <td>
                      <Link to={`/servers/${g.server_id}`}>{g.server}</Link> <EnvBadge env={g.env} />
                      <div className="text-secondary small">
                        {g.hostname}:{g.port}
                      </div>
                    </td>
                    <td>
                      <code>{g.account}</code>
                    </td>
                    <td>
                      <code>{g.principal}</code>
                    </td>
                    <td>
                      {viaLabel(g.via)}
                      {g.via === 'device' && g.device_id && (
                        <div className="text-secondary small">
                          <Link to={`/grants?view=subject&type=device&subject=${encodeURIComponent(g.device_id)}`} title={g.device_id}>
                            <code>{shorten(g.device_id, 10)}</code>
                          </Link>
                          {' · '}{t('pages.users.directDevice')}
                        </div>
                      )}
                    </td>
                    <td>
                      {g.expires_at ? fmtTime(g.expires_at) : t('pages.users.noExpiry')} {g.expired && <Badge kind="bad">{t('portal.expired')}</Badge>}
                    </td>
                    <td>
                      {g.sensitive && <Badge kind="warn">{t('pages.users.sensitive')}</Badge>}
                      {g.hardware_key_required && <Badge kind="warn">{t('pages.users.hardwareRequired')}</Badge>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {a.grants.length === 0 && <Empty>{t('pages.users.noGrants')}</Empty>}
          </TableWrap>
          <p>
            <Link to={`/grants?view=subject&type=user&subject=${encodeURIComponent(username)}`}>{t('pages.users.manage')}</Link>
          </p>

          <h2 className="h3 mt-4 mb-3">{t('pages.users.liveCerts')}</h2>
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>Serial</th>
                  <th>Principals</th>
                  <th>{t('portal.device')}</th>
                  <th>{t('portal.status')}</th>
                  <th>{t('portal.status')}</th>
                </tr>
              </thead>
              <tbody>
                {a.live_certs.map((c) => (
                  <tr key={c.serial}>
                    <td>
                      <Link to={`/audit?serial=${encodeURIComponent(c.serial)}&range=all`}>{c.serial}</Link>
                    </td>
                    <td>{c.principals.map((p) => <Badge key={p}>{p}</Badge>)}</td>
                    <td>
                      <code>{shorten(c.device_id, 10)}</code>
                    </td>
                    <td>
                      {fmtTime(c.valid_after)} - {fmtTime(c.valid_until)}
                    </td>
                    <td>{c.revoked ? <Badge kind="bad">{t('portal.revoked')}</Badge> : <Badge kind="ok">{t('portal.active')}</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {a.live_certs.length === 0 && <Empty>{t('pages.users.noCerts')}</Empty>}
          </TableWrap>
        </>
      )}

      <h2 className="h3 mt-4 mb-3">{t('pages.users.deviceSection')}</h2>
      <ErrorBox message={devices.error} onRetry={devices.reload} />
      {devices.data && <DeviceTable devices={devices.data} onChanged={reloadAll} />}

      {revoking && a && (
        <ConfirmDialog
          title={`${t('pages.users.revoke')} ${username}`}
          danger
          confirmText={username}
          confirmLabel={t('pages.users.revoke')}
          run={async () => {
            for (const sub of a.subs) await api.revokeUser(sub);
            return <>{t('pages.users.revokeResult', { username })}</>;
          }}
          onClose={(done) => {
            setRevoking(false);
            if (done) reloadAll();
          }}
        >
          <p>
            {t('pages.users.revokeConfirm', { username, subs: a.subs.join(', ') })}
          </p>
          <ul>
            <li>{t('pages.users.revokeRule1')}</li>
            <li>{t('pages.users.revokeRule2')}</li>
            <li>{t('pages.users.revokeRule3')}</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}

function DeviceTable({ devices, onChanged }: { devices: Device[]; onChanged: () => void }) {
  const { t } = useTranslation();
  const { features } = useFeatures();
  return (
    <TableWrap>
      <table className={TABLE_CLASS}>
        <thead>
          <tr>
            <th>{t('usersTable.name')}</th>
            <th>{t('usersTable.platform')}</th>
            <th>{t('usersTable.key')}</th>
            <th>{t('usersTable.status')}</th>
            <th>{t('usersTable.lastSeen')}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <td>
                {d.name}
                <div className="text-secondary small">
                  <Link to={`/audit?device_id=${encodeURIComponent(d.id)}&range=all`}>
                    <code>{shorten(d.id, 10)}</code>
                  </Link>
                </div>
              </td>
              <td>{d.platform}</td>
              <td>
                <DeviceKeyCell device={d} adminAttestationEnabled={features?.admin_attestation} />
              </td>
              <td>
                <StatusBadge status={d.status} />
              </td>
              <td>{fmtTime(d.last_seen_at)}</td>
              <td>
                <DeviceActions device={d} onChanged={onChanged} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {devices.length === 0 && <Empty>{t('pages.users.noDevices')}</Empty>}
    </TableWrap>
  );
}
