import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import type { ExecProfile } from '../api/types';
import { ExecVersionDialog } from '../components/ExecVersionDialog';
import { WorkloadFeatureGate } from '../components/WorkloadParts';
import { Alert, Badge, Crumbs, Empty, ErrorBox, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime, shorten } from '../lib/format';
import { broadRegexReasons, type BroadRegexReason, usedByCount } from '../lib/workloads';
import { useAsync } from '../lib/useAsync';

export function ExecProfilesPage() {
  return (
    <WorkloadFeatureGate>
      <ExecProfilesList />
    </WorkloadFeatureGate>
  );
}

export function ExecProfileDetailPage() {
  return (
    <WorkloadFeatureGate>
      <ExecProfileDetail />
    </WorkloadFeatureGate>
  );
}

const REASON_KEY: Record<BroadRegexReason, string> = {
  matchAll: 'execProfiles.regex.matchAll',
  unbounded: 'execProfiles.regex.unbounded',
  unanchored: 'execProfiles.regex.unanchored',
};

function ExecProfilesList() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const list = useAsync(() => api.listExecProfiles(), [api]);
  const [creating, setCreating] = useState(false);
  const profiles = list.data?.profiles ?? [];

  return (
    <>
      <PageHeader
        title={t('execProfiles.title')}
        actions={
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            <Icon name="plus" />
            <span className="ms-1">{t('execProfiles.create')}</span>
          </button>
        }
      />
      <p className="text-secondary">{t('execProfiles.intro')}</p>
      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && !list.data && <Loading />}
      {list.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>{t('execProfiles.table.name')}</th>
                <th>{t('execProfiles.table.version')}</th>
                <th>{t('execProfiles.table.argv')}</th>
                <th>{t('execProfiles.table.runtime')}</th>
                <th>{t('execProfiles.table.warnings')}</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((p) => (
                <tr key={p.name}>
                  <td>
                    <Link to={`/exec-profiles/${encodeURIComponent(p.name)}`}>
                      <code>{p.name}</code>
                    </Link>
                  </td>
                  <td>v{p.version}</td>
                  <td>
                    {p.argv === null ? <Badge kind="bad">{t('execProfiles.shell')}</Badge> : <code title={p.argv.join(' ')}>{shorten(p.argv.join(' '), 60)}</code>}
                    {p.pty && <Badge>pty</Badge>}
                  </td>
                  <td>{t('execProfiles.runtimeValue', { n: p.max_runtime_seconds })}</td>
                  <td>{(p.warnings?.length ?? 0) > 0 ? <Badge kind="warn">{p.warnings?.length}</Badge> : <span className="text-secondary">-</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {profiles.length === 0 && <Empty>{t('execProfiles.empty')}</Empty>}
        </TableWrap>
      )}
      {creating && (
        <ExecVersionDialog
          onClose={(done) => {
            setCreating(false);
            if (done) list.reload();
          }}
        />
      )}
    </>
  );
}

function ExecProfileDetail() {
  const { t } = useTranslation();
  const { name = '' } = useParams();
  const { api } = useAuth();
  const res = useAsync(() => api.getExecProfile(name), [api, name]);
  const [creating, setCreating] = useState(false);
  const versions = useMemo(() => [...(res.data?.profiles ?? [])].sort((a, b) => b.version - a.version), [res.data]);
  const latest = versions[0];

  if (res.error) return <ErrorBox message={res.error} onRetry={res.reload} />;
  if (!latest) return <Loading />;

  return (
    <>
      <PageHeader
        pretitle={<Crumbs parent={{ to: '/exec-profiles', label: t('execProfiles.title') }} current={latest.name} />}
        title={<code>{latest.name}</code>}
        actions={
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            {t('execProfiles.detail.newVersion')}
          </button>
        }
      />
      <Alert kind="info">{t('execProfiles.detail.immutableNotice')}</Alert>
      {versions.map((p) => (
        <VersionCard key={p.version} profile={p} />
      ))}
      {creating && (
        <ExecVersionDialog
          name={latest.name}
          from={latest}
          onClose={(done) => {
            setCreating(false);
            if (done) res.reload();
          }}
        />
      )}
    </>
  );
}

function VersionCard({ profile: p }: { profile: ExecProfile }) {
  const { t } = useTranslation();
  const params = Object.entries(p.params);
  return (
    <div className="card mb-3">
      <div className="card-header d-flex align-items-center gap-2 flex-wrap">
        <strong>v{p.version}</strong>
        <span className="text-secondary small">
          {p.created_by} / {fmtTime(p.created_at)}
        </span>
        <span className="ms-auto">{t('execProfiles.detail.usedBy', { n: usedByCount(p) })}</span>
      </div>
      <div className="card-body">
        {p.description && <p>{p.description}</p>}
        <div className="mb-2">
          <div className="text-secondary small">{t('execProfiles.detail.argv')}</div>
          {p.argv === null ? (
            <Alert kind="error">{t('execProfiles.detail.shellWarning')}</Alert>
          ) : (
            <pre className="mb-0">
              <code>{p.argv.join('\n')}</code>
            </pre>
          )}
        </div>
        <div className="mb-2">
          <Badge>{p.pty ? t('execProfiles.detail.ptyOn') : t('execProfiles.detail.ptyOff')}</Badge>
          <Badge>{t('execProfiles.runtimeValue', { n: p.max_runtime_seconds })}</Badge>
        </div>
        <h3 className="h5">{t('execProfiles.detail.params')}</h3>
        {params.length === 0 ? (
          <div className="text-secondary small">{t('execProfiles.detail.noParams')}</div>
        ) : (
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>{t('execProfiles.detail.paramName')}</th>
                  <th>{t('execProfiles.detail.paramRule')}</th>
                  <th>{t('execProfiles.detail.paramWarnings')}</th>
                </tr>
              </thead>
              <tbody>
                {params.map(([name, rule]) => {
                  const reasons = rule.regex !== undefined ? broadRegexReasons(rule.regex) : [];
                  return (
                    <tr key={name}>
                      <td>
                        <code>{name}</code>
                      </td>
                      <td>
                        {rule.regex !== undefined ? (
                          <>
                            <span className="text-secondary small">regex </span>
                            <code>{rule.regex}</code>
                          </>
                        ) : (
                          <>
                            <span className="text-secondary small">enum </span>
                            <code>{(rule.enum ?? []).join(', ')}</code>
                          </>
                        )}
                      </td>
                      <td>
                        {reasons.map((r) => (
                          <div key={r} className="text-warning small">
                            {t(REASON_KEY[r] as never)}
                          </div>
                        ))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableWrap>
        )}
        {(p.warnings ?? []).length > 0 && (
          <Alert kind="warn">
            <div className="fw-bold mb-1">{t('execProfiles.detail.caWarnings')}</div>
            <ul className="mb-0 ps-3">
              {(p.warnings ?? []).map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          </Alert>
        )}
        <h3 className="h5 mt-3">{t('execProfiles.detail.usedByTitle')}</h3>
        {(p.used_by ?? []).length === 0 ? (
          <div className="text-secondary small">{t('execProfiles.detail.noUsage')}</div>
        ) : (
          <ul className="mb-0">
            {(p.used_by ?? []).map((u) => (
              <li key={u}>
                <code>{u}</code>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
