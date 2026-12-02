import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { CANCELLED, useDangerous } from '../lib/useDangerous';
import { accountsAdded } from '../lib/dangerous';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { useFeatures } from '../auth/useFeatures';
import { ConfirmDialog, RevokedCerts, type ConfirmOutcome } from '../components/ConfirmDialog';
import { InstallCard } from '../components/InstallCard';
import { NodePinnedBadge } from '../components/NodePinnedBadge';
import { SecretField } from '../components/SecretField';
import { GrantSubject } from '../components/GrantSubject';
import { ServerForm } from '../components/ServerForm';
import { ServerTagsCard } from '../components/ServerTagsCard';
import { Alert, Badge, Crumbs, Datagrid, DataItem, Empty, EnvBadge, ErrorBox, Field, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap, ctl } from '../components/ui';
import { describeRevokedHostCerts } from '../lib/hostCerts';
import { canRotateNodeSecret, describeCancelledSessions } from '../lib/nodeSecret';
import { describeOldSecretStatus, describeRotatedSecretPurgeFailed } from '../lib/rotatedSecret';
import { describeClientRemoval } from '../lib/provision';
import { fmtTime } from '../lib/format';
import { subjectView } from '../lib/grantSubject';
import { useAsync } from '../lib/useAsync';
import { serverToRequest, validateAccount } from '../lib/validate';
import { errorMessage } from '../api/client';

/** /servers/by-name/:name: tra id từ danh sách (audit chỉ có tên server) rồi chuyển trang. */
export function ServerByName() {
  const { name = '' } = useParams();
  const { t } = useTranslation();
  const { api } = useAuth();
  const navigate = useNavigate();
  const r = useAsync(async () => {
    const s = (await api.listServers()).find((x) => x.name === name);
    if (s) navigate(`/servers/${s.id}`, { replace: true });
    return s ?? null;
  }, [api, name]);
  if (r.error) return <ErrorBox message={r.error} onRetry={r.reload} />;
  if (r.data === null) {
    return (
      <Alert kind="warn">
        {t('pages.serverDetail.notFoundByName', { name })} <Link to={`/audit?server=${encodeURIComponent(name)}`}>{t('pages.serverDetail.viewAudit')}</Link>.
      </Alert>
    );
  }
  return <Loading />;
}

export function ServerDetailPage() {
  const { id = '' } = useParams();
  const { t } = useTranslation();
  const { api } = useAuth();
  const navigate = useNavigate();
  const srv = useAsync(() => api.getServer(id), [api, id]);
  const { features } = useFeatures();
  const grants = useAsync(() => api.listGrants({ server_id: id }), [api, id]);
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [newAccount, setNewAccount] = useState('');
  const [accountErr, setAccountErr] = useState<string | undefined>();
  const [adding, setAdding] = useState(false);
  const [notice, setNotice] = useState<string | undefined>();
  const addDanger = useDangerous('server-accounts');

  const s = srv.data;

  async function addAccount(ev: FormEvent) {
    ev.preventDefault();
    if (!s) return;
    const a = newAccount.trim();
    const msg = validateAccount(a, s.accounts);
    setAccountErr(msg ?? undefined);
    if (msg) return;
    setAdding(true);
    try {
      // Thêm account mới là thao tác nguy hiểm (0.10.0): token nâng quyền/đăng nhập gần đây, form giữ nguyên.
      const req = serverToRequest(s, { accounts: [...s.accounts, a] });
      const r = await addDanger.run(() => api.updateServer(s.id, req, { dangerous: accountsAdded(s.accounts, req.accounts) }));
      if (r === CANCELLED) return;
      setNewAccount('');
      setNotice(undefined);
      srv.reload();
    } catch (e) {
      setAccountErr(errorMessage(e));
    } finally {
      setAdding(false);
    }
  }

  if (srv.error) return <ErrorBox message={srv.error} onRetry={srv.reload} />;
  if (!s) return <Loading />;

  return (
    <>
      <PageHeader
        pretitle={<Crumbs parent={{ to: '/servers', label: 'Servers' }} current={s.name} />}
        title={
          <>
            {s.name} <EnvBadge env={s.env} />
          </>
        }
        actions={
          <>
            <Link className="btn" to={`/grants?server=${s.id}`}>
              {t('pages.serverDetail.manageGrants')}
            </Link>
            <Link className="btn" to={`/audit?server=${encodeURIComponent(s.name)}`}>
              {t('portal.audit')}
            </Link>
            <Link className="btn" to={`/certs?server=${encodeURIComponent(s.name)}`}>
              {t('portal.certificates')}
            </Link>
            <button className="btn" onClick={() => setEditing(true)}>
              {t('portal.edit')}
            </button>
            {canRotateNodeSecret(features, s) && (
              <button className="btn btn-outline-warning" onClick={() => setRotating(true)}>
                {t('components.newSecret')}
              </button>
            )}
            <button className="btn btn-outline-danger" onClick={() => setDeleting(true)}>
              {t('pages.serverDetail.deleteServer')}
            </button>
          </>
        }
      />
      {notice && <Alert kind="ok">{notice}</Alert>}
      <div className="card mb-3">
        <div className="card-body">
          <Datagrid>
            <DataItem title="Hostname">
              {s.hostname}:{s.port}
            </DataItem>
            <DataItem title={t('pages.serverDetail.connectionAddress')}>
              {s.address ? (
                <>
                  {s.address}
                  <div className="form-hint">{t('pages.serverDetail.addressHint')}</div>
                </>
              ) : (
                <span className="text-secondary">{t('pages.serverDetail.emptyAddress')}</span>
              )}
            </DataItem>
            <DataItem title={t('pages.serverDetail.description')}>{s.description || <span className="text-secondary">{t('pages.serverDetail.empty')}</span>}</DataItem>
            <DataItem title={t('pages.serverDetail.nodeClient')}>
              {s.node_client ? (
                <>
                  {s.node_client}
                  <NodePinnedBadge server={s} />
                </>
              ) : (
                <span className="text-secondary">{t('pages.servers.unassigned')}</span>
              )}
            </DataItem>
            <DataItem title="ID">
              <code>{s.id}</code>
            </DataItem>
            <DataItem title={t('pages.serverDetail.createdUpdated')}>
              {fmtTime(s.created_at)} / {fmtTime(s.updated_at)}
            </DataItem>
          </Datagrid>
        </div>
      </div>

      <InstallCard server={s} onEdit={() => setEditing(true)} />
      {addDanger.dialog}

      <h2 className="h3 mt-4 mb-3">{t('pages.serverDetail.accountsTitle')}</h2>
      <div className="card mb-3">
        <div className="card-body">
          <p className="text-secondary small">
            {t('pages.serverDetail.accountsHint')}
          </p>
          <ul className="tags-list list-unstyled mb-3 p-0">
            {s.accounts.map((a) => (
              <li key={a} className="tag">
                <code>{a}</code>
                {a === 'root' && <Badge kind="bad">root</Badge>}
                <button type="button" className="btn-close" aria-label={t('pages.serverDetail.removeAccountAria', { account: a })} title={t('pages.serverDetail.removeAccount')} onClick={() => setRemoving(a)} />
              </li>
            ))}
            {s.accounts.length === 0 && <li className="text-secondary">{t('pages.serverDetail.noAccounts')}</li>}
          </ul>
          <form className="row g-2 align-items-end" onSubmit={addAccount} noValidate>
            <Field label={t('pages.serverDetail.addAccount')} error={accountErr} className="col-sm-6 col-md-4">
              <input
                className={ctl(accountErr)}
                value={newAccount}
                onChange={(e) => setNewAccount(e.target.value)}
                spellCheck={false}
                placeholder="ubuntu"
              />
            </Field>
            <div className="col-auto">
              <button className="btn btn-primary" disabled={adding || !newAccount.trim()}>
                <Icon name="plus" />
                <span className="ms-1">{adding ? t('components.addProgress') : t('portal.add')}</span>
              </button>
            </div>
          </form>
        </div>
      </div>

      <ServerTagsCard server={s} onChanged={srv.reload} />

      <h2 className="h3 mt-4 mb-3">{t('pages.serverDetail.grantsTitle')}</h2>
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {grants.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>{t('portal.account')}</th>
                <th>{t('pages.grants.grantedTo')}</th>
                <th>{t('portal.time')}</th>
                <th>{t('portal.reason')}</th>
              </tr>
            </thead>
            <tbody>
              {grants.data.map((g) => (
                <tr key={g.id} className={g.expired ? 'dim' : undefined}>
                  <td>
                    <code>{g.account}</code>
                  </td>
                  <td>
                    <GrantSubject view={subjectView(g)} />
                  </td>
                  <td>{g.expires_at ? fmtTime(g.expires_at) : t('portal.notExpired')} {g.expired && <Badge kind="bad">{t('portal.expired')}</Badge>}</td>
                  <td>{g.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {grants.data.length === 0 && <Empty>{t('pages.serverDetail.noServerGrants')}</Empty>}
        </TableWrap>
      )}
      <p className="text-secondary small">
        {t('pages.serverDetail.grantsHintBefore')} <Link to="/grants?view=subject">{t('pages.grants.title')}</Link> {t('pages.serverDetail.grantsHintAfter')}
      </p>

      {editing && (
        <ServerForm
          server={s}
          onClose={(changed, info) => {
            setEditing(false);
            if (changed) {
              const hostCerts = describeRevokedHostCerts(info?.revokedHosts);
              setNotice(hostCerts ? t('pages.serverDetail.savedWithDetails', { details: hostCerts }) : t('pages.serverDetail.saved'));
              srv.reload();
            }
          }}
        />
      )}
      {removing && (
        <ConfirmDialog
          title={t('pages.serverDetail.removeAccountTitle', { account: removing })}
          danger
          confirmLabel={t('pages.serverDetail.removeAccount')}
          reauthOnDemand="server-accounts"
          run={async (retry) => {
            const r = await api.updateServer(s.id, serverToRequest(s, { accounts: s.accounts.filter((x) => x !== removing) }), { dangerous: retry === true });
            return <RevokedCerts n={r.revoked_certs} prefix={t('pages.serverDetail.removedAccountPrefix', { accounts: r.removed_accounts.join(', ') || removing })} />;
          }}
          onClose={(done) => {
            setRemoving(null);
            if (done) {
              srv.reload();
              grants.reload();
            }
          }}
        >
          <p>
            {t('pages.serverDetail.removeAccountPrompt', { account: removing, server: s.name })}
          </p>
          <ul>
            <li>{t('pages.serverDetail.removeAccountRule1', { principal: `${s.name}:${removing}` })}</li>
            <li>{t('pages.serverDetail.removeAccountRule2', { principal: `${s.name}:${removing}` })}</li>
          </ul>
        </ConfirmDialog>
      )}
      {rotating && (
        <ConfirmDialog
          title={t('pages.serverDetail.rotateTitle', { node: s.node_client })}
          danger
          confirmText={s.name}
          reauth="node-secret-rotate"
          keycloak="clients"
          confirmLabel={t('components.newSecret')}
          run={async () => {
            const r = await api.rotateNodeClientSecret(s.id);
            // Secret mới chỉ nằm trong ReactNode này (state của hộp thoại): đóng hộp thoại hoặc rời trang là mất.
            const purgeWarning = describeRotatedSecretPurgeFailed(r);
            const out: ConfirmOutcome = {
              outcome: true,
              // Cảnh báo purge nằm cùng hộp kết quả với secret mới (không tự ẩn), nên nâng cả hộp lên kiểu nguy hiểm.
              kind: purgeWarning ? 'error' : 'warn',
              node: (
                <>
                  {purgeWarning && (
                    <p className="mb-2">
                      <strong>{t('pages.serverDetail.securityWarning')}:</strong> {purgeWarning}
                    </p>
                  )}
                  <p className="mb-2">
                    {t('pages.serverDetail.secretCreated', { node: r.node_client })} {describeOldSecretStatus(r)} {describeCancelledSessions(r)}
                  </p>
                  {describeRevokedHostCerts(r.revoked_host_certs) && <p className="mb-2">{describeRevokedHostCerts(r.revoked_host_certs)}</p>}
                  <p className="mb-2">
                    {t('pages.serverDetail.secretOnce')}
                  </p>
                  <SecretField label={t('pages.serverDetail.newClientSecret')} secret={r.node_client_secret} />
                </>
              ),
            };
            return out;
          }}
          onClose={() => setRotating(false)}
        >
          <p>
            {t('pages.serverDetail.rotatePrompt', { node: s.node_client, server: s.name, hostname: s.hostname, port: s.port })}
          </p>
          <ul>
            <li>{t('pages.serverDetail.rotateRule1')}</li>
            <li>{t('pages.serverDetail.rotateRule2')}</li>
            <li>{t('pages.serverDetail.rotateRule3')}</li>
            <li>{t('pages.serverDetail.rotateRule4')}</li>
            <li>{t('pages.serverDetail.rotateRule5')}</li>
          </ul>
        </ConfirmDialog>
      )}
      {deleting && (
        <ConfirmDialog
          title={t('pages.serverDetail.deleteTitle', { name: s.name })}
          danger
          confirmText={s.name}
          reauth="server-delete"
          keycloak="clients"
          confirmLabel={t('pages.serverDetail.deleteServer')}
          run={async () => {
            const r = await api.deleteServer(s.id);
            const kc = describeClientRemoval(r);
            const out: ConfirmOutcome = {
              outcome: true,
              kind: kc?.kind ?? 'ok',
              node: (
                <>
                  <RevokedCerts n={r.revoked_certs} hosts={r.revoked_host_certs} prefix={t('pages.serverDetail.deletedPrefix', { name: s.name })} />
                  {kc && (
                    <div className="mt-2">
                      <strong>{t(kc.kind === 'warn' ? 'pages.serverDetail.keycloakNotDeleted' : 'pages.serverDetail.keycloakClient')}</strong>
                      {kc.text}
                    </div>
                  )}
                </>
              ),
            };
            return out;
          }}
          onClose={(done) => {
            setDeleting(false);
            if (done) navigate('/servers', { replace: true });
          }}
        >
          <p>
            {t('pages.serverDetail.deletePrompt', { name: s.name, hostname: s.hostname, port: s.port, environment: s.env })}
          </p>
          <ul>
            <li>{t('pages.serverDetail.deleteRule1', { count: grants.data?.length ?? 0 })}</li>
            <li>{t('pages.serverDetail.deleteRule2', { principal: `${s.name}:*` })}</li>
            <li>{t('pages.serverDetail.deleteRule3', { hostname: s.hostname })}</li>
            {features?.node_client_provisioning && s.node_client && <li>{t('pages.serverDetail.deleteRule4', { node: s.node_client })}</li>}
            <li>{t('pages.serverDetail.deleteRule5')}</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
