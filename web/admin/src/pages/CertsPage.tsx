import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { Badge, Check, Empty, ErrorBox, Field, FilterCard, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime, shorten } from '../lib/format';
import { usePaged } from '../lib/useAsync';

export function CertsPage() {
  const { t } = useTranslation();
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
      <PageHeader title={t('pages.certs.title')} />
      <FilterCard
        onSubmit={(e) => {
          e.preventDefault();
          apply({ user: userDraft.trim(), server: serverDraft.trim(), active });
        }}
      >
        <Field label={t('pages.certs.exactUser')} className="col-md-4">
          <input className="form-control" value={userDraft} onChange={(e) => setUserDraft(e.target.value)} spellCheck={false} />
        </Field>
        <Field label={t('pages.certs.serverName')} className="col-md-4">
          <input className="form-control" value={serverDraft} onChange={(e) => setServerDraft(e.target.value)} spellCheck={false} />
        </Field>
        <div className="col-md-4 d-flex align-items-center justify-content-between gap-3">
          <Check checked={active} onChange={(c) => apply({ user, server, active: c })}>
            {t('pages.certs.activeOnly')}
          </Check>
          <button className="btn btn-primary">{t('certsPage.filter')}</button>
        </div>
      </FilterCard>
      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && <Loading />}
      {!list.loading && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>Serial</th>
                <th>{t('certsTable.user')}</th>
                <th>Principals</th>
                <th>{t('certsTable.validity')}</th>
                <th>{t('certsTable.status')}</th>
                <th>{t('certsTable.deviceIp')}</th>
              </tr>
            </thead>
            <tbody>
              {list.items.map((c) => {
                const expired = Date.parse(c.valid_until) < Date.now();
                const u = c.user ?? c.key_id.split('@')[0] ?? '';
                return (
                  <tr key={c.serial}>
                    <td>
                      <Link to={`/audit?serial=${encodeURIComponent(c.serial)}&range=all`} title={t('pages.certs.certLog')}>
                        {c.serial}
                      </Link>
                    </td>
                    <td>
                      <Link to={`/users/${encodeURIComponent(u)}`}>{u}</Link>
                      <div className="text-secondary small">{t('certsPage.issuedAt', { time: fmtTime(c.created_at) })}</div>
                    </td>
                    <td>
                      {c.principals.map((p) => (
                        <Badge key={p}>{p}</Badge>
                      ))}
                    </td>
                    <td>
                      {fmtTime(c.valid_after)}
                      <div className="text-secondary small">{t('certsPage.validUntil', { time: fmtTime(c.valid_until) })}</div>
                    </td>
                    <td>
                      {c.revoked ? <Badge kind="bad">{t('status.revoked')}</Badge> : expired ? <Badge>{t('portal.expired')}</Badge> : <Badge kind="ok">{t('portal.active')}</Badge>}
                    </td>
                    <td>
                      <Link to={`/audit?device_id=${encodeURIComponent(c.device_id)}&range=all`}>
                        <code>{shorten(c.device_id, 10)}</code>
                      </Link>
                      <div className="text-secondary small">{c.remote_addr}</div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {list.items.length === 0 && <Empty>{t('pages.certs.noMatch')}</Empty>}
        </TableWrap>
      )}
      {list.hasMore && (
        <button className="btn mb-3" disabled={list.loadingMore} onClick={list.loadMore}>
          {list.loadingMore ? t('portal.loading') : t('portal.loadMore')}
        </button>
      )}
    </>
  );
}
