import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog, RevokedCerts } from '../components/ConfirmDialog';
import { AddAccessDialog, ApproveAccessDialog, RejectAccessDialog } from '../components/WorkloadDialogs';
import {
  AccessStatusBadge,
  SensitiveBadge,
  targetText,
  UntrustedBlock,
  VerifiedValue,
  WorkloadFeatureGate,
  WorkloadStatusBadge,
} from '../components/WorkloadParts';
import { Alert, Badge, Crumbs, DataItem, Datagrid, Empty, ErrorBox, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import type { CertRecord, WorkloadAccess } from '../api/types';
import { fmtTime } from '../lib/format';
import { canDecide, canResume, canRevokeAccess, canSuspend, SUBJECT_MAX_CHARS, shortDigest, untrustedView } from '../lib/workloads';
import { useAsync } from '../lib/useAsync';

export function WorkloadDetailPage() {
  return (
    <WorkloadFeatureGate>
      <WorkloadDetail />
    </WorkloadFeatureGate>
  );
}

type Dialog =
  | { kind: 'addAccess' }
  | { kind: 'approve'; access: WorkloadAccess }
  | { kind: 'reject'; access: WorkloadAccess }
  | { kind: 'revokeAccess'; access: WorkloadAccess }
  | { kind: 'suspend' }
  | { kind: 'resume' }
  | { kind: 'revokeCerts' };

function WorkloadDetail() {
  const { t } = useTranslation();
  const { id = '' } = useParams();
  const { api } = useAuth();
  const wl = useAsync(() => api.getWorkload(id), [api, id]);
  const w = wl.data;
  // Chứng chỉ workload mang KeyID "wl-<tên>@<fp16>" và user "wl-<tên>" (CA dành tiền tố này riêng cho workload).
  const certs = useAsync<CertRecord[]>(
    () => (w ? api.listCerts({ user: `wl-${w.name}` }, undefined, 20).then((p) => p.certs) : Promise.resolve([])),
    [api, w?.name],
  );
  const [dialog, setDialog] = useState<Dialog | null>(null);

  if (wl.error) return <ErrorBox message={wl.error} onRetry={wl.reload} />;
  if (!w) return <Loading />;

  const displayName = untrustedView(w.name, 80).text;
  const reloadAll = () => {
    wl.reload();
    certs.reload();
  };
  const close = (done: boolean) => {
    setDialog(null);
    if (done) reloadAll();
  };
  const pendingCount = w.access.filter(canDecide).length;

  return (
    <>
      <PageHeader
        pretitle={<Crumbs parent={{ to: '/workloads', label: t('workloads.title') }} current={displayName || '-'} />}
        title={
          <span className="d-inline-flex align-items-center gap-2 flex-wrap">
            <span>{displayName || '-'}</span>
            <WorkloadStatusBadge status={w.status} />
          </span>
        }
        actions={
          <>
            <button className="btn btn-primary" onClick={() => setDialog({ kind: 'addAccess' })}>
              {t('workloads.detail.addAccess')}
            </button>
            {canResume(w) && (
              <button className="btn" onClick={() => setDialog({ kind: 'resume' })}>
                {t('workloads.detail.resume')}
              </button>
            )}
            {canSuspend(w) && (
              <button className="btn btn-outline-danger" onClick={() => setDialog({ kind: 'suspend' })}>
                {t('workloads.detail.suspend')}
              </button>
            )}
            <button className="btn btn-outline-danger" onClick={() => setDialog({ kind: 'revokeCerts' })}>
              {t('workloads.detail.revokeCerts')}
            </button>
          </>
        }
      />

      {pendingCount > 0 && <Alert kind="warn">{t('workloads.detail.pendingNotice', { n: pendingCount })}</Alert>}
      {w.status === 'pending' && <Alert kind="info">{t('workloads.detail.pendingIdentity')}</Alert>}

      {/* Khối 1: dữ liệu CA xác minh hoặc do admin nhập. */}
      <h2 className="h3 mt-3 mb-2">{t('workloads.detail.verifiedTitle')}</h2>
      <div className="card mb-3">
        <div className="card-body">
          <p className="text-secondary small mb-3">{t('workloads.detail.verifiedHint')}</p>
          <Datagrid>
            <DataItem title={t('workloads.detail.issuer')}>
              <VerifiedValue value={w.issuer} />
            </DataItem>
            <DataItem title={t('workloads.detail.subject')}>
              <VerifiedValue value={w.subject} max={SUBJECT_MAX_CHARS} />
            </DataItem>
            <DataItem title={t('workloads.detail.kind')}>{t(`workloads.kind.${w.kind}`)}</DataItem>
            <DataItem title={t('workloads.detail.origin')}>{t(`workloads.origin.${w.origin}`)}</DataItem>
            <DataItem title={t('workloads.detail.pinned')}>
              <KeyValues values={w.claims} empty={t('workloads.detail.none')} />
            </DataItem>
            <DataItem title={t('workloads.detail.seen')}>
              <KeyValues values={w.seen_claims} empty={t('workloads.detail.none')} />
            </DataItem>
            <DataItem title={t('workloads.detail.sourceCidrs')}>
              {w.source_cidrs.length ? w.source_cidrs.map((c) => <Badge key={c}>{c}</Badge>) : <span className="text-secondary">{t('workloads.detail.none')}</span>}
            </DataItem>
            <DataItem title={t('workloads.detail.lastSeen')}>{w.last_seen_at ? fmtTime(w.last_seen_at) : '-'}</DataItem>
            <DataItem title={t('workloads.detail.reviewDue')}>{w.review_due ? fmtTime(w.review_due) : '-'}</DataItem>
            {w.enroll_ip && (
              <DataItem title={t('workloads.detail.enrollIp')}>
                <code>{w.enroll_ip}</code>
              </DataItem>
            )}
            <DataItem title={t('workloads.detail.createdBy')}>
              {w.created_by !== undefined ? <VerifiedValue value={w.created_by} /> : '-'} / {fmtTime(w.created_at)}
            </DataItem>
            {w.related && w.related.length > 0 && (
              <DataItem title={t('workloads.detail.related')}>
                {w.related.map((r, i) => (
                  <div key={`${i}-${r}`}>
                    <VerifiedValue value={r} max={80} />
                  </div>
                ))}
              </DataItem>
            )}
          </Datagrid>
        </div>
      </div>

      {/* Khối 2: lời khai của workload, không tin cậy: chỉ hiển thị dạng văn bản thuần, trong khối code. */}
      <h2 className="h3 mt-3 mb-2">{t('workloads.detail.declaredTitle')}</h2>
      <div className="card mb-3 border-warning">
        <div className="card-body">
          <Alert kind="warn">{t('workloads.detail.declaredWarning')}</Alert>
          <UntrustedBlock label={t('workloads.detail.declaredName')} value={w.name} max={80} />
          <UntrustedBlock label={t('workloads.detail.declaredOwner')} value={w.owner} max={120} />
          <UntrustedBlock label={t('workloads.detail.declaredDescription')} value={w.description} />
        </div>
      </div>

      {/* Mục quyền và phiếu duyệt. */}
      <h2 className="h3 mt-4 mb-2">{t('workloads.detail.accessTitle')}</h2>
      {w.access.length === 0 && <Empty>{t('workloads.detail.noAccess')}</Empty>}
      {w.access.map((a) => (
        <div className="card mb-3" key={a.id}>
          <div className="card-header d-flex align-items-center gap-2 flex-wrap">
            <AccessStatusBadge status={a.status} />
            <SensitiveBadge sensitive={a.sensitive} />
            <span className="ms-auto d-flex gap-2 flex-wrap">
              {canDecide(a) && (
                <>
                  <button className="btn btn-sm btn-primary" onClick={() => setDialog({ kind: 'approve', access: a })}>
                    {t('workloads.detail.approve')}
                  </button>
                  <button className="btn btn-sm btn-outline-danger" onClick={() => setDialog({ kind: 'reject', access: a })}>
                    {t('workloads.detail.reject')}
                  </button>
                </>
              )}
              {canRevokeAccess(a) && (
                <button className="btn btn-sm btn-outline-danger" onClick={() => setDialog({ kind: 'revokeAccess', access: a })}>
                  {t('workloads.detail.revokeAccess')}
                </button>
              )}
            </span>
          </div>
          <div className="card-body">
            <Datagrid>
              <DataItem title={t('workloads.detail.target')}>{targetText(a)}</DataItem>
              <DataItem title={t('workloads.detail.account')}>
                <code>{a.account}</code>
              </DataItem>
              <DataItem title={t('workloads.detail.profile')}>
                {a.profile ? (
                  <Link to={`/exec-profiles/${encodeURIComponent(a.profile)}`}>
                    <code>
                      {a.profile}@{a.profile_version ?? '-'}
                    </code>
                  </Link>
                ) : (
                  <span>{t('workloads.detail.shell')}</span>
                )}
              </DataItem>
              <DataItem title={t('workloads.detail.ttl')}>{t('workloads.detail.ttlValue', { n: a.ttl_seconds })}</DataItem>
              <DataItem title={t('workloads.detail.accessCidrs')}>
                {a.source_cidrs.length ? a.source_cidrs.map((c) => <Badge key={c}>{c}</Badge>) : <span className="text-secondary">{t('workloads.detail.none')}</span>}
              </DataItem>
              <DataItem title={t('workloads.detail.expiresAt')}>{a.expires_at ? fmtTime(a.expires_at) : t('workloads.detail.never')}</DataItem>
              <DataItem title={t('workloads.detail.requiredApprovals')}>{a.required_approvals}</DataItem>
              <DataItem title={t('workloads.detail.digest')}>
                <code title={a.digest ?? ''}>{shortDigest(a.digest)}</code>
              </DataItem>
            </Datagrid>
            {a.sensitive_reasons && a.sensitive_reasons.length > 0 && (
              <div className="mt-2 small">
                {t('workloads.detail.sensitiveReasons')}: <code>{a.sensitive_reasons.join(', ')}</code>
              </div>
            )}
            <UntrustedBlock label={t('workloads.detail.accessName')} value={a.name} max={80} />
            <UntrustedBlock label={t('workloads.detail.accessReason')} value={a.reason} />
            {a.warnings && a.warnings.length > 0 && (
              <Alert kind="warn">
                <div className="fw-bold mb-1">{t('workloads.detail.caWarnings')}</div>
                <ul className="mb-0 ps-3">
                  {a.warnings.map((x, i) => (
                    <li key={i}>{x}</li>
                  ))}
                </ul>
              </Alert>
            )}
            <h3 className="h5 mt-3">{t('workloads.detail.approvalsTitle')}</h3>
            <TableWrap>
              <table className={TABLE_CLASS}>
                <thead>
                  <tr>
                    <th>{t('workloads.detail.adminName')}</th>
                    <th>{t('workloads.detail.decision')}</th>
                    <th>{t('workloads.detail.time')}</th>
                    <th>{t('workloads.detail.digest')}</th>
                    <th>{t('workloads.detail.note')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(a.approvals ?? []).map((p, i) => (
                    <tr key={`${p.created_at}-${i}`}>
                      <td>
                        {p.admin_name}
                        {p.self_approved && <Badge kind="warn">{t('workloads.detail.selfApproved')}</Badge>}
                      </td>
                      <td>{t(`workloads.decision.${p.decision}`)}</td>
                      <td>{fmtTime(p.created_at)}</td>
                      <td>
                        <code title={p.digest}>{shortDigest(p.digest)}</code>
                      </td>
                      <td>{p.note ?? ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {(a.approvals ?? []).length === 0 && <Empty>{t('workloads.detail.noApprovals')}</Empty>}
            </TableWrap>
          </div>
        </div>
      ))}

      {/* Chứng chỉ gần đây của workload. */}
      <h2 className="h3 mt-4 mb-2">{t('workloads.detail.certsTitle')}</h2>
      <ErrorBox message={certs.error} onRetry={certs.reload} />
      {certs.loading && !certs.data && <Loading />}
      {certs.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>Serial</th>
                <th>Key ID</th>
                <th>Principals</th>
                <th>{t('workloads.detail.certValidUntil')}</th>
                <th>{t('workloads.detail.certStatus')}</th>
              </tr>
            </thead>
            <tbody>
              {certs.data.map((c) => (
                <tr key={c.serial}>
                  <td>
                    <code>{c.serial}</code>
                  </td>
                  <td>
                    <code>{c.key_id}</code>
                  </td>
                  <td>
                    {c.principals.map((p) => (
                      <Badge key={p}>{p}</Badge>
                    ))}
                  </td>
                  <td>{fmtTime(c.valid_until)}</td>
                  <td>{c.revoked ? <Badge kind="bad">{t('status.revoked')}</Badge> : <Badge kind="ok">{t('portal.active')}</Badge>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {certs.data.length === 0 && <Empty>{t('workloads.detail.noCerts')}</Empty>}
        </TableWrap>
      )}

      {dialog?.kind === 'addAccess' && <AddAccessDialog workloadId={w.id} onClose={close} />}
      {dialog?.kind === 'approve' && <ApproveAccessDialog workloadId={w.id} access={dialog.access} onClose={close} />}
      {dialog?.kind === 'reject' && <RejectAccessDialog workloadId={w.id} access={dialog.access} onClose={close} />}
      {dialog?.kind === 'revokeAccess' && (
        <ConfirmDialog
          title={t('workloads.revokeAccess.title')}
          danger
          confirmLabel={t('workloads.revokeAccess.confirm')}
          run={async () => {
            const r = await api.revokeWorkloadAccess(w.id, dialog.access.id);
            return <RevokedCerts n={r.revoked_certs} prefix={t('workloads.revokeAccess.result')} />;
          }}
          onClose={close}
        >
          <p>{t('workloads.revokeAccess.intro', { target: targetText(dialog.access) })}</p>
          <ul>
            <li>{t('workloads.revokeAccess.certs')}</li>
            <li>{t('workloads.revokeAccess.noReuse')}</li>
          </ul>
        </ConfirmDialog>
      )}
      {dialog?.kind === 'suspend' && (
        <ConfirmDialog
          title={t('workloads.suspend.title')}
          danger
          confirmLabel={t('workloads.suspend.confirm')}
          run={async () => {
            const r = await api.suspendWorkload(w.id);
            return <RevokedCerts n={r.revoked_certs} prefix={t('workloads.suspend.result')} />;
          }}
          onClose={close}
        >
          <p>{t('workloads.suspend.intro')}</p>
          <ul>
            <li>{t('workloads.suspend.stopIssue')}</li>
            <li>{t('workloads.suspend.revokeCerts')}</li>
          </ul>
        </ConfirmDialog>
      )}
      {dialog?.kind === 'resume' && (
        <ConfirmDialog
          title={t('workloads.resume.title')}
          reauth="workload-resume"
          confirmLabel={t('workloads.resume.confirm')}
          run={async () => {
            await api.resumeWorkload(w.id);
            return t('workloads.resume.done');
          }}
          onClose={close}
        >
          <p>{t('workloads.resume.intro')}</p>
        </ConfirmDialog>
      )}
      {dialog?.kind === 'revokeCerts' && (
        <ConfirmDialog
          title={t('workloads.revokeCerts.title')}
          danger
          confirmLabel={t('workloads.revokeCerts.confirm')}
          run={async () => {
            const r = await api.revokeWorkloadCerts(w.id);
            return <RevokedCerts n={r.revoked_certs} prefix={t('workloads.revokeCerts.result')} />;
          }}
          onClose={close}
        >
          <p>{t('workloads.revokeCerts.intro')}</p>
        </ConfirmDialog>
      )}
    </>
  );
}

/** Cặp khóa=giá trị (claim). Khóa và giá trị do CA/admin đặt, vẫn hiển thị dạng văn bản đã làm sạch. */
function KeyValues({ values, empty }: { values: Record<string, string>; empty: string }) {
  const entries = Object.entries(values);
  if (entries.length === 0) return <span className="text-secondary">{empty}</span>;
  return (
    <div>
      {entries.map(([k, v]) => (
        <div key={k}>
          <VerifiedValue value={k} max={80} /> = <VerifiedValue value={v} max={200} />
        </div>
      ))}
    </div>
  );
}
