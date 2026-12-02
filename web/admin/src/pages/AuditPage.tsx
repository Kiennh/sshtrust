import { Fragment, useEffect, useMemo, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router-dom';
import { errorMessage, type CsvExport } from '../api/client';
import type { AuditEvent, AuditResult } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { Alert, Badge, Check, Datagrid, DataItem, Empty, ErrorBox, Field, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import {
  ACTION_GROUPS,
  ACTION_LABELS,
  RANGES,
  RANGE_LABELS,
  auditViewToParams,
  isoToLocalInput,
  localInputToISO,
  parseAuditView,
  resolveAuditFilter,
  validateAuditView,
  type AuditView,
  type Range,
} from '../lib/auditFilter';
import { auditDetailSummary } from '../lib/auditDetail';
import { CSV_MAX_ROWS } from '../lib/csv';
import { fmtTime, shorten } from '../lib/format';
import { usePaged } from '../lib/useAsync';

const COL = 'col-sm-6 col-lg-3';

export function AuditPage() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [sp, setSp] = useSearchParams();
  const spKey = sp.toString();
  const view = useMemo(() => parseAuditView(new URLSearchParams(spKey)), [spKey]);
  const [draft, setDraft] = useState<AuditView>(view);
  const [formError, setFormError] = useState<string | undefined>();
  const [refreshKey, setRefreshKey] = useState(0);

  // Đổi URL từ liên kết chéo => đồng bộ lại form.
  useEffect(() => setDraft(view), [view]);

  // Tính from/to một lần cho mỗi lần áp dụng bộ lọc (không đổi theo từng lần render).
  const filter = useMemo(() => resolveAuditFilter(view), [view, refreshKey]);

  const list = usePaged(
    async (cursor) => {
      const p = await api.listAudit(filter, cursor);
      return { items: p.events, next: p.next_cursor };
    },
    [api, filter],
  );

  function apply(ev: FormEvent) {
    ev.preventDefault();
    const msg = validateAuditView(draft);
    setFormError(msg ?? undefined);
    if (msg) return;
    setSp(auditViewToParams(draft), { replace: false });
    setRefreshKey((k) => k + 1);
  }

  function reset() {
    setSp(new URLSearchParams());
    setRefreshKey((k) => k + 1);
  }

  const setText = (k: 'user' | 'actor' | 'server' | 'account' | 'device_id' | 'serial' | 'source', v: string) =>
    setDraft((d) => ({ ...d, [k]: v }));

  const toggleGroup = (prefix: string) =>
    setDraft((d) => {
      const cur = d.action ?? [];
      const next = cur.includes(prefix) ? cur.filter((x) => x !== prefix) : [...cur, prefix];
      return { ...d, action: next };
    });

  const exp = useExport(filter);
  const customActions = (draft.action ?? []).filter((a) => !ACTION_GROUPS.some((g) => g.prefix === a));

  return (
    <>
      <PageHeader
        title={t('pages.audit.title')}
        actions={
          <>
            <button className="btn" onClick={() => setRefreshKey((k) => k + 1)}>
              <Icon name="refresh" />
              <span className="ms-1">{t('pages.audit.refresh')}</span>
            </button>
            <button className="btn" disabled={exp.busy} onClick={() => exp.run()}>
              <Icon name="download" />
              <span className="ms-1">{exp.busy ? t('pages.audit.exporting') : t('pages.audit.export')}</span>
            </button>
          </>
        }
      />
      <ExportNotice exp={exp} />
      <form className="card mb-3" onSubmit={apply}>
        <div className="card-body">
        <div className="row g-3">
          <TextField label={t('portal.users')} value={draft.user} onChange={(v) => setText('user', v)} />
          <TextField label={t('pages.audit.actor')} value={draft.actor} onChange={(v) => setText('actor', v)} />
          <TextField label={t('portal.server')} value={draft.server} onChange={(v) => setText('server', v)} />
          <TextField label={t('portal.account')} value={draft.account} onChange={(v) => setText('account', v)} />
          <TextField label={`${t('portal.device')} (ID)`} value={draft.device_id} onChange={(v) => setText('device_id', v)} />
          <TextField label="Serial" value={draft.serial} onChange={(v) => setText('serial', v)} />
          <TextField label="Source (ca or node:<client>)" value={draft.source} onChange={(v) => setText('source', v)} />
          <Field label={t('pages.audit.result')} className={COL}>
            <select className="form-select" value={draft.result ?? ''} onChange={(e) => setDraft((d) => ({ ...d, result: e.target.value as AuditResult | '' }))}>
              <option value="">{t('portal.all')}</option>
              <option value="ok">Success</option>
              <option value="denied">Denied</option>
              <option value="error">Error</option>
            </select>
          </Field>
          <Field label={t('pages.audit.range')} className={COL}>
            <select className="form-select" value={draft.range} onChange={(e) => setDraft((d) => ({ ...d, range: e.target.value as Range }))}>
              {RANGES.map((r) => (
                <option key={r} value={r}>
                  {RANGE_LABELS[r]}
                </option>
              ))}
            </select>
          </Field>
          {draft.range === 'custom' && (
            <>
              <Field label={t('pages.audit.from')} className={COL}>
                <input type="datetime-local" className="form-control" value={isoToLocalInput(draft.from)} onChange={(e) => setDraft((d) => ({ ...d, from: localInputToISO(e.target.value) || undefined }))} />
              </Field>
              <Field label={t('pages.audit.toExclusive')} className={COL}>
                <input type="datetime-local" className="form-control" value={isoToLocalInput(draft.to)} onChange={(e) => setDraft((d) => ({ ...d, to: localInputToISO(e.target.value) || undefined }))} />
              </Field>
            </>
          )}
        </div>
        <fieldset className="mt-3">
          <legend className="form-label float-none">{t('pages.audit.actionGroup')}</legend>
          {ACTION_GROUPS.map((g) => (
            <Check key={g.prefix} inline checked={(draft.action ?? []).includes(g.prefix)} onChange={() => toggleGroup(g.prefix)}>
              {g.label} <code>{g.prefix}</code>
            </Check>
          ))}
          {customActions.length > 0 && <span className="text-secondary small"> + other URL actions: {customActions.join(', ')}</span>}
        </fieldset>
        {formError && <div className="text-danger small mt-2">{formError}</div>}
        </div>
        <div className="card-footer">
          <div className="btn-list">
            <button className="btn btn-primary">
              <Icon name="search" />
              <span className="ms-1">{t('pages.audit.lookup')}</span>
            </button>
            <button type="button" className="btn" onClick={reset}>
              {t('pages.audit.clear')}
            </button>
          </div>
        </div>
      </form>

      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && <Loading />}
      {!list.loading && (
        <TableWrap>
          <table className={`${TABLE_CLASS} audit`}>
            <thead>
              <tr>
                <th />
                <th>Thời gian</th>
                <th>Hành động</th>
                <th>Kết quả</th>
                <th>Người dùng</th>
                <th>Server / account</th>
                <th>Thiết bị / serial</th>
                <th>Nguồn</th>
              </tr>
            </thead>
            <tbody>
              {list.items.map((e) => (
                <AuditRow key={e.id} e={e} />
              ))}
            </tbody>
          </table>
          {list.items.length === 0 && !list.error && <Empty>{t('pages.audit.noMatch')}</Empty>}
        </TableWrap>
      )}
      <p className="text-secondary small">
        {t('pages.audit.loaded', { count: list.items.length })}{list.hasMore ? t('pages.audit.more') : ''}.
      </p>
      {list.hasMore && (
        <button className="btn mb-3" disabled={list.loadingMore} onClick={list.loadMore}>
          {list.loadingMore ? t('portal.loading') : t('portal.loadMore')}
        </button>
      )}
    </>
  );
}

function TextField({ label, value, onChange }: { label: string; value: string | undefined; onChange: (v: string) => void }) {
  return (
    <Field label={label} className={COL}>
      <input className="form-control" value={value ?? ''} onChange={(e) => onChange(e.target.value)} spellCheck={false} autoComplete="off" />
    </Field>
  );
}

function AuditRow({ e }: { e: AuditEvent }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const unverified = e.source.startsWith('node:') && e.verified === false;
  const enc = encodeURIComponent;
  return (
    <Fragment>
      <tr className={`result-${e.result}`}>
        <td>
          <button
            type="button"
            className="btn btn-sm btn-icon btn-ghost-secondary"
            aria-expanded={open}
            aria-label={open ? t('pages.audit.collapse') : t('pages.audit.expand')}
            onClick={() => setOpen((o) => !o)}
          >
            <Icon name={open ? 'chevron-down' : 'chevron-right'} />
          </button>
        </td>
        <td className="text-nowrap">{fmtTime(e.at)}</td>
        <td>
          {ACTION_LABELS[e.action] ?? e.action}
          <div className="text-secondary small">
            <code>{e.action}</code>
          </div>
        </td>
        <td>
          <Badge kind={e.result === 'ok' ? 'ok' : e.result === 'denied' ? 'warn' : 'bad'}>{e.result === 'ok' ? 'Success' : e.result === 'denied' ? 'Denied' : 'Error'}</Badge>
          {unverified && (
            <Badge kind="warn" title="Node-reported event; serial/key_id does not match a CA-issued certificate">
              {t('pages.audit.unverified')}
            </Badge>
          )}
        </td>
        <td>
          {e.user ? <Link to={`/users/${enc(e.user)}`}>{e.user}</Link> : <span className="text-secondary">-</span>}
          {e.actor_username && e.actor_username !== e.user && <div className="text-secondary small">bởi {e.actor_username}</div>}
        </td>
        <td>
          {e.server ? <Link to={`/servers/by-name/${enc(e.server)}`}>{e.server}</Link> : <span className="text-secondary">-</span>}
          {e.account && <span>:{e.account}</span>}
        </td>
        <td>
          {e.device_id && (
            <div>
              <Link to={`/audit?device_id=${enc(e.device_id)}&range=all`} title={e.device_id}>
                <code>{shorten(e.device_id, 10)}</code>
              </Link>
            </div>
          )}
          {e.serial && (
            <div>
              <Link to={`/audit?serial=${enc(e.serial)}&range=all`}>#{e.serial}</Link>
            </div>
          )}
        </td>
        <td>
          {e.source}
          <div className="text-secondary small">{e.remote_addr}</div>
        </td>
      </tr>
      {open && (
        <tr className="detail-row">
          <td />
          <td colSpan={7}>
            <Datagrid>
              <DataItem title={t('pages.audit.eventId')}>{e.id}</DataItem>
              <DataItem title={t('pages.audit.targetObject')}>
                {e.target_type} <code>{e.target_id}</code>
              </DataItem>
              <DataItem title={t('pages.audit.actor')}>
                {e.actor_username || '-'} <code>{e.actor_sub}</code>
              </DataItem>
              {e.user_sub && (
                <DataItem title={t('pages.audit.userSub')}>
                  <code>{e.user_sub}</code>
                </DataItem>
              )}
            </Datagrid>
            {auditDetailSummary(e.action, e.detail).length > 0 && (
              <Datagrid>
                {auditDetailSummary(e.action, e.detail).map((i) => (
                  <DataItem key={i.title} title={i.title}>
                    {i.value}
                  </DataItem>
                ))}
              </Datagrid>
            )}
            <pre>{JSON.stringify(e.detail, null, 2)}</pre>
          </td>
        </tr>
      )}
    </Fragment>
  );
}

interface Exporter {
  busy: boolean;
  error?: string;
  last: CsvExport | null;
  run: (cursor?: string) => Promise<void>;
}

function useExport(filter: ReturnType<typeof resolveAuditFilter>): Exporter {
  const { api } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [last, setLast] = useState<CsvExport | null>(null);

  async function run(cursor?: string) {
    setBusy(true);
    setError(undefined);
    try {
      const r = await api.exportAuditCsv(filter, cursor);
      setLast(r);
      const url = URL.createObjectURL(r.blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sshtrust-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '')}${cursor ? '-tiep' : ''}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return { busy, error, last, run };
}

function ExportNotice({ exp }: { exp: Exporter }) {
  const { t } = useTranslation();
  const { busy, error, last, run } = exp;
  if (!error && !last) return null;
  return (
    <div>
      <ErrorBox message={error} />
      {last && !error && (
        <Alert kind={last.truncated ? 'warn' : 'ok'}>
          {t('pages.audit.exportRows', { count: last.rows })}
          {last.truncated && (
            <>
              {' '}
              <strong>{t('pages.audit.truncated')}</strong> (CA exports at most {CSV_MAX_ROWS.toLocaleString()} rows per request): the file does not include
              toàn bộ sự kiện khớp bộ lọc.{' '}
              {last.nextCursor ? (
                <button className="btn btn-sm" disabled={busy} onClick={() => run(last.nextCursor)}>
                  {t('pages.audit.continueExport')}
                </button>
              ) : (
                <>
                  Hãy thu hẹp khoảng thời gian rồi xuất lại, hoặc gọi API với <code>format=csv</code> và <code>cursor</code> lấy từ
                  header <code>X-SSHTrust-Next-Cursor</code> (trình duyệt không đọc được header này khi CA chưa khai{' '}
                  <code>Access-Control-Expose-Headers</code>).
                </>
              )}
            </>
          )}
        </Alert>
      )}
    </div>
  );
}
