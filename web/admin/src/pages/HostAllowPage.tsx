import { useState, type FormEvent } from 'react';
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
      <PageHeader title="Hostname được phép cấp host certificate" />
      <p className="text-secondary">
        Node của một server (có <code>node_client</code>) chỉ xin được host certificate cho <strong>đúng hostname của server</strong> nếu hostname đó khớp
        một mẫu dưới đây. Mẫu là tên chính xác hoặc glob theo nhãn (<code>*.prod.evg.internal</code>; <code>*</code> không vượt dấu chấm).
        Không có mẫu nào thì nhánh này tắt (CA từ chối, chỉ còn <code>policy.hosts</code> tĩnh). Thay đổi có hiệu lực ngay, không cần khởi động lại CA.
        Thêm hoặc gỡ mẫu là thao tác nguy hiểm: cần đăng nhập lại gần đây.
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
          Đã thêm mẫu <code>{added.pattern}</code>: {added.servers} server có node client đang khớp.
          {added.warning && (
            <>
              {' '}
              <strong>Mẫu rộng.</strong> {added.warning}
            </>
          )}
        </Alert>
      )}

      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && !data && <Loading />}
      {data && (
        <>
          <p className="text-secondary small">
            Mẫu do admin thêm: <strong>{adminQuota(data.admin_patterns, data.max_admin_patterns)}</strong> (mẫu từ cấu hình CA không tính vào giới hạn).
          </p>
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>Mẫu</th>
                  <th>Nguồn</th>
                  <th>Người thêm</th>
                  <th>Ngày thêm</th>
                  <th>Server khớp</th>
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
                            <Icon name="alert-triangle" /> mẫu quá rộng
                          </Badge>
                          <div className="text-warning small">{e.warning}</div>
                        </div>
                      )}
                    </td>
                    <td>
                      {e.source === 'config' ? (
                        <Badge title="policy.host_allow trong file cấu hình CA: chỉ sửa được bằng file cấu hình rồi khởi động lại CA">
                          <Icon name="lock" /> {SOURCE_LABELS.config}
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
                          {e.affected_if_removed.length} chỉ khớp mẫu này
                        </div>
                      )}
                    </td>
                    <td className="text-end">
                      {canRemoveEntry(e) ? (
                        <button className="btn btn-sm btn-outline-danger" onClick={() => setRemoving(e)}>
                          Gỡ
                        </button>
                      ) : (
                        <span className="text-secondary small">không gỡ được</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data.patterns.length === 0 && (
              <Empty>Chưa có mẫu nào: node không xin được host certificate theo hostname của server (chỉ còn cấu hình tĩnh policy.hosts).</Empty>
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
            Thêm mẫu hostname
          </label>
          <div className="input-group">
            <input
              id="host-allow-pattern"
              className={ctl(fieldError)}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="*.prod.evg.internal hoặc ads3.evg.internal"
              autoComplete="off"
              spellCheck={false}
              aria-describedby="host-allow-hint"
              disabled={busy || full}
            />
            <button className="btn btn-primary" disabled={busy || full}>
              <Icon name="plus" />
              <span className="ms-1">{busy ? 'Đang thêm…' : 'Thêm mẫu'}</span>
            </button>
            {fieldError && <div className="invalid-feedback">{fieldError}</div>}
          </div>
          <div className="form-hint mt-2" id="host-allow-hint">
            Chữ thường a-z, số, <code>- . * ?</code> (chỉ <code>*</code> và <code>?</code> là ký tự đại diện, không có lớp ký tự <code>[ ]</code>); glob cần ít nhất 2 nhãn cố định (không nhận <code>*</code>, <code>*.internal</code>). CA chuẩn hóa mẫu và
            kiểm tra lại. Mẫu mới mở rộng phạm vi hostname được cấp host certificate (không thu hồi được tới khi hết hạn).
          </div>
          {full && count && <div className="text-danger small mt-2">Đã đủ {count.max} mẫu do admin thêm: gỡ bớt mẫu không dùng hoặc gộp bằng mẫu rộng hơn.</div>}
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
