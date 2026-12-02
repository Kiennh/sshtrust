import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { errorMessage } from '../api/client';
import type { HostAllowEntry } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { invalidateFeatures } from '../auth/useFeatures';
import { HostAllowRemoveDialog } from '../components/HostAllowRemoveDialog';
import { Alert, Badge, Empty, ErrorBox, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap, ctl } from '../components/ui';
import {
  adminQuota,
  canRemoveEntry,
  describeAddError,
  entryKey,
  formatServer,
  normalizePatternInput,
  SOURCE_LABELS,
  validateHostAllowPattern,
} from '../lib/hostAllow';
import { fmtTime } from '../lib/format';
import { useAsync } from '../lib/useAsync';
import { CANCELLED, useDangerous } from '../lib/useDangerous';

/** /host-allow: mẫu hostname được phép cấp host certificate cho node (GET/POST/DELETE /v1/admin/host-allow, 0.8.0). */
export function HostAllowPage() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const list = useAsync(() => api.getHostAllow(), [api]);
  const [removing, setRemoving] = useState<HostAllowEntry | null>(null);
  const [added, setAdded] = useState<HostAllowEntry | null>(null);

  // Sau khi thêm/gỡ: tải lại danh sách và bỏ bản features đã nhớ (form server đọc features.host_allow).
  const refresh = () => {
    invalidateFeatures(api);
    list.reload();
  };

  const data = list.data;
  return (
    <>
      <PageHeader title={t('pages.hostAllow.title')} />
      <p className="text-secondary">
        {t('pages.hostAllow.description')}
      </p>

      <AddForm
        count={data ? { admin: data.admin_patterns, max: data.max_admin_patterns } : undefined}
        onAdded={(e) => {
          setAdded(e);
          refresh();
        }}
        onStale={refresh}
      />
      {added && (
        <Alert kind={added.warning ? 'warn' : 'ok'}>
          {t('pages.hostAllow.addedNotice', { pattern: added.pattern, servers: added.servers })}
          {added.warning && <> {t('pages.hostAllow.broadNotice')} {added.warning}</>}
        </Alert>
      )}

      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && !data && <Loading />}
      {data && (
        <>
          <p className="text-secondary small">
            {t('pages.hostAllow.adminPatterns', { value: adminQuota(data.admin_patterns, data.max_admin_patterns) })}
          </p>
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>{t('pages.hostAllow.pattern')}</th>
                  <th>{t('pages.hostAllow.source')}</th>
                  <th>{t('pages.hostAllow.addedBy')}</th>
                  <th>{t('pages.hostAllow.addedAt')}</th>
                  <th>{t('pages.hostAllow.matchingServers')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.patterns.map((e) => (
                  <tr key={entryKey(e)}>
                    <td>
                      <code>{e.pattern}</code>
                      {e.warning && (
                        <div className="mt-1">
                          <Badge kind="warn" title={e.warning}>
                            <Icon name="alert-triangle" /> {t('pages.hostAllow.broadPattern')}
                          </Badge>
                          <div className="text-warning small">{e.warning}</div>
                        </div>
                      )}
                    </td>
                    <td>
                      {e.source === 'config' ? (
                        <Badge title="policy.host_allow trong file cấu hình CA: chỉ sửa được bằng file cấu hình rồi khởi động lại CA">
                          <Icon name="lock" /> {t('pages.hostAllow.sourceConfig')}
                        </Badge>
                      ) : (
                        <Badge kind="env-dev">{SOURCE_LABELS.admin}</Badge>
                      )}
                    </td>
                    <td>{e.created_by_username || <span className="text-secondary">-</span>}</td>
                    <td className="text-nowrap">{e.source === 'admin' ? fmtTime(e.created_at) : <span className="text-secondary">-</span>}</td>
                    <td>
                      {e.servers}
                      {e.affected_if_removed.length > 0 && (
                        <div className="text-secondary small" title={e.affected_if_removed.map(formatServer).join(', ')}>
                          {t('pages.hostAllow.matchingOnly', { count: e.affected_if_removed.length })}
                        </div>
                      )}
                    </td>
                    <td className="text-end">
                      {canRemoveEntry(e) ? (
                        <button className="btn btn-sm btn-outline-danger" onClick={() => setRemoving(e)}>
                          {t('pages.hostAllow.remove')}
                        </button>
                      ) : (
                        <span className="text-secondary small">{t('pages.hostAllow.noRemove')}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.patterns.length === 0 && (
              <Empty>{t('pages.hostAllow.noPatterns')}</Empty>
            )}
          </TableWrap>
          <p className="text-secondary small">
            Cột "Server khớp" đếm server có node client mà hostname khớp mẫu. Xem hostname từng server ở <Link to="/servers">Servers</Link>; lịch sử thay đổi ở{' '}
            <Link to="/audit?action=host_allow.&range=all">Log truy cập</Link>.
          </p>
        </>
      )}
      {removing && (
        <HostAllowRemoveDialog
          entry={removing}
          onClose={(done) => {
            setRemoving(null);
            if (done) refresh();
          }}
        />
      )}
    </>
  );
}

function AddForm({
  count,
  onAdded,
  onStale,
}: {
  count?: { admin: number; max: number };
  onAdded: (e: HostAllowEntry) => void;
  onStale: () => void;
}) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const dangerous = useDangerous('host-allow-add');
  const [value, setValue] = useState('');
  const [fieldError, setFieldError] = useState<string | undefined>();
  const [apiError, setApiError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const full = count !== undefined && count.admin >= count.max;

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const err = validateHostAllowPattern(value);
    setFieldError(err ?? undefined);
    setApiError(undefined);
    if (err) return;
    const pattern = normalizePatternInput(value);
    setBusy(true);
    try {
      const r = await dangerous.run(() => api.addHostAllow(pattern));
      if (r === CANCELLED) return;
      setValue('');
      onAdded(r);
    } catch (e) {
      const d = describeAddError(e);
      setApiError(d.message ?? errorMessage(e));
      if (d.stale) onStale();
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <form className="card mb-3" onSubmit={submit} noValidate>
        <div className="card-body">
          <label className="form-label" htmlFor="host-allow-pattern">
            {t('pages.hostAllow.addPattern')}
          </label>
          <div className="input-group">
            <input
              id="host-allow-pattern"
              className={ctl(fieldError)}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={t('pages.hostAllow.placeholder')}
              autoComplete="off"
              spellCheck={false}
              aria-describedby="host-allow-hint"
              disabled={busy || full}
            />
            <button className="btn btn-primary" disabled={busy || full}>
              <Icon name="plus" />
              <span className="ms-1">{busy ? t('pages.hostAllow.adding') : t('pages.hostAllow.addPattern')}</span>
            </button>
            {fieldError && <div className="invalid-feedback">{fieldError}</div>}
          </div>
          <div className="form-hint mt-2" id="host-allow-hint">
            {t('pages.hostAllow.hint')}
          </div>
          {full && count && <div className="text-danger small mt-2">{t('pages.hostAllow.quotaFull', { count: count.max })}</div>}
          {apiError && (
            <div className="alert alert-danger mt-3 mb-0" role="alert">
              {apiError}
            </div>
          )}
        </div>
      </form>
      {dangerous.dialog}
    </>
  );
}
