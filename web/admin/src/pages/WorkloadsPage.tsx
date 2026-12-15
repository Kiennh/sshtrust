import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { CreateWorkloadDialog } from '../components/WorkloadDialogs';
import { VerifiedValue, WorkloadFeatureGate, WorkloadStatusBadge } from '../components/WorkloadParts';
import { Badge, Empty, ErrorBox, Field, FilterCard, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime } from '../lib/format';
import type { WorkloadKind, WorkloadStatus } from '../api/types';
import { LIST_LIMIT, pendingTotal, untrustedView } from '../lib/workloads';
import { useAsync } from '../lib/useAsync';

const STATUSES: WorkloadStatus[] = ['pending', 'active', 'suspended', 'rejected'];
const KINDS: WorkloadKind[] = ['ci', 'agent'];

export function WorkloadsPage() {
  return (
    <WorkloadFeatureGate>
      <WorkloadsList />
    </WorkloadFeatureGate>
  );
}

function WorkloadsList() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [sp, setSp] = useSearchParams();
  const status = sp.get('status') ?? '';
  const kind = sp.get('kind') ?? '';
  const owner = sp.get('owner') ?? '';
  const q = sp.get('q') ?? '';
  const [draft, setDraft] = useState({ owner, q });
  const [creating, setCreating] = useState(false);

  const list = useAsync(
    () =>
      api.listWorkloads({
        status: (STATUSES as string[]).includes(status) ? (status as WorkloadStatus) : undefined,
        kind: (KINDS as string[]).includes(kind) ? (kind as WorkloadKind) : undefined,
        owner: owner || undefined,
        q: q || undefined,
        limit: LIST_LIMIT,
      }),
    [api, status, kind, owner, q],
  );

  const apply = (next: { status: string; kind: string; owner: string; q: string }) => {
    const p = new URLSearchParams();
    if (next.status) p.set('status', next.status);
    if (next.kind) p.set('kind', next.kind);
    if (next.owner) p.set('owner', next.owner);
    if (next.q) p.set('q', next.q);
    setSp(p, { replace: true });
  };

  const items = list.data?.workloads ?? [];
  const pending = pendingTotal(items);

  return (
    <>
      <PageHeader
        title={t('workloads.title')}
        actions={
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            <Icon name="plus" />
            <span className="ms-1">{t('workloads.register')}</span>
          </button>
        }
      />
      <p className="text-secondary">{t('workloads.intro')}</p>

      <FilterCard
        onSubmit={(e) => {
          e.preventDefault();
          apply({ status, kind, owner: draft.owner.trim(), q: draft.q.trim() });
        }}
      >
        <Field label={t('workloads.filter.status')} className="col-md-3">
          <select className="form-select" value={status} onChange={(e) => apply({ status: e.target.value, kind, owner, q })}>
            <option value="">{t('workloads.any')}</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {t(`workloads.status.${s}`)}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t('workloads.filter.kind')} className="col-md-2">
          <select className="form-select" value={kind} onChange={(e) => apply({ status, kind: e.target.value, owner, q })}>
            <option value="">{t('workloads.any')}</option>
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {t(`workloads.kind.${k}`)}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t('workloads.filter.owner')} className="col-md-2">
          <input className="form-control" value={draft.owner} onChange={(e) => setDraft((d) => ({ ...d, owner: e.target.value }))} spellCheck={false} />
        </Field>
        <Field label={t('workloads.filter.name')} className="col-md-3">
          <input className="form-control" value={draft.q} onChange={(e) => setDraft((d) => ({ ...d, q: e.target.value }))} spellCheck={false} />
        </Field>
        <div className="col-md-2">
          <button className="btn btn-primary w-100">{t('workloads.filter.apply')}</button>
        </div>
      </FilterCard>

      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && !list.data && <Loading />}
      {list.data && (
        <>
          <div className="d-flex align-items-center gap-2 mb-2">
            <Badge kind={pending > 0 ? 'warn' : undefined}>{t('workloads.pendingTotal', { n: pending })}</Badge>
            <span className="text-secondary small">{t('workloads.count', { n: items.length })}</span>
          </div>
          {items.length >= LIST_LIMIT && <div className="alert alert-warning">{t('workloads.limitReached', { n: LIST_LIMIT })}</div>}
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>{t('workloads.table.name')}</th>
                  <th>{t('workloads.table.kind')}</th>
                  <th>{t('workloads.table.issuer')}</th>
                  <th>{t('workloads.table.status')}</th>
                  <th>{t('workloads.table.access')}</th>
                  <th>{t('workloads.table.lastSeen')}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((w) => (
                  <tr key={w.id}>
                    <td>
                      <Link to={`/workloads/${encodeURIComponent(w.id)}`}>{untrustedView(w.name, 80).text}</Link>
                      <div className="text-secondary small">
                        <VerifiedValue value={w.subject} max={40} />
                      </div>
                    </td>
                    <td>{t(`workloads.kind.${w.kind}`)}</td>
                    <td>
                      <VerifiedValue value={w.issuer} />
                    </td>
                    <td>
                      <WorkloadStatusBadge status={w.status} />
                    </td>
                    <td>
                      {w.access.length}{' '}
                      {w.pending_access > 0 && <Badge kind="warn">{t('workloads.pendingBadge', { n: w.pending_access })}</Badge>}
                    </td>
                    <td>{w.last_seen_at ? fmtTime(w.last_seen_at) : <span className="text-secondary">-</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {items.length === 0 && <Empty>{t('workloads.empty')}</Empty>}
          </TableWrap>
        </>
      )}

      {creating && (
        <CreateWorkloadDialog
          onClose={(done) => {
            setCreating(false);
            if (done) list.reload();
          }}
        />
      )}
    </>
  );
}
