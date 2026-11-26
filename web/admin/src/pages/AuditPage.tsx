import { Fragment, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { errorMessage, type CsvExport } from '../api/client';
import type { AuditEvent, AuditResult } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { Alert, Badge, Empty, ErrorBox, Loading, TableWrap } from '../components/ui';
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
import { CSV_MAX_ROWS } from '../lib/csv';
import { fmtTime, shorten } from '../lib/format';
import { usePaged } from '../lib/useAsync';

const RESULT_LABELS: Record<AuditResult, string> = { ok: 'Thành công', denied: 'Từ chối', error: 'Lỗi' };

export function AuditPage() {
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

  const customActions = (draft.action ?? []).filter((a) => !ACTION_GROUPS.some((g) => g.prefix === a));

  return (
    <>
      <div className="page-head">
        <h1>Log truy cập (Audit)</h1>
        <div className="actions">
          <button className="btn" onClick={() => setRefreshKey((k) => k + 1)}>
            Làm mới
          </button>
          <ExportButton filter={filter} />
        </div>
      </div>
      <form className="panel" onSubmit={apply}>
        <div className="grid">
          <TextField label="Người dùng" value={draft.user} onChange={(v) => setText('user', v)} />
          <TextField label="Người thực hiện" value={draft.actor} onChange={(v) => setText('actor', v)} />
          <TextField label="Server" value={draft.server} onChange={(v) => setText('server', v)} />
          <TextField label="Account" value={draft.account} onChange={(v) => setText('account', v)} />
          <TextField label="Thiết bị (ID)" value={draft.device_id} onChange={(v) => setText('device_id', v)} />
          <TextField label="Serial" value={draft.serial} onChange={(v) => setText('serial', v)} />
          <TextField label="Nguồn (ca hoặc node:<client>)" value={draft.source} onChange={(v) => setText('source', v)} />
          <label className="field">
            <span>Kết quả</span>
            <select value={draft.result ?? ''} onChange={(e) => setDraft((d) => ({ ...d, result: e.target.value as AuditResult | '' }))}>
              <option value="">Tất cả</option>
              <option value="ok">Thành công</option>
              <option value="denied">Từ chối</option>
              <option value="error">Lỗi</option>
            </select>
          </label>
          <label className="field">
            <span>Khoảng thời gian</span>
            <select value={draft.range} onChange={(e) => setDraft((d) => ({ ...d, range: e.target.value as Range }))}>
              {RANGES.map((r) => (
                <option key={r} value={r}>
                  {RANGE_LABELS[r]}
                </option>
              ))}
            </select>
          </label>
          {draft.range === 'custom' && (
            <>
              <label className="field">
                <span>Từ</span>
                <input type="datetime-local" value={isoToLocalInput(draft.from)} onChange={(e) => setDraft((d) => ({ ...d, from: localInputToISO(e.target.value) || undefined }))} />
              </label>
              <label className="field">
                <span>Đến (không gồm)</span>
                <input type="datetime-local" value={isoToLocalInput(draft.to)} onChange={(e) => setDraft((d) => ({ ...d, to: localInputToISO(e.target.value) || undefined }))} />
              </label>
            </>
          )}
        </div>
        <fieldset className="field">
          <legend>Nhóm hành động (không chọn = tất cả)</legend>
          {ACTION_GROUPS.map((g) => (
            <label key={g.prefix} className="inline">
              <input type="checkbox" checked={(draft.action ?? []).includes(g.prefix)} onChange={() => toggleGroup(g.prefix)} /> {g.label}{' '}
              <code>{g.prefix}</code>
            </label>
          ))}
          {customActions.length > 0 && <span className="muted small"> + hành động khác từ URL: {customActions.join(', ')}</span>}
        </fieldset>
        {formError && <small className="field-error">{formError}</small>}
        <div className="actions">
          <button className="btn btn-primary">Tra cứu</button>
          <button type="button" className="btn" onClick={reset}>
            Xóa bộ lọc
          </button>
        </div>
      </form>

      <ErrorBox message={list.error} onRetry={list.reload} />
      {list.loading && <Loading />}
      {!list.loading && (
        <TableWrap>
          <table className="audit">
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
          {list.items.length === 0 && !list.error && <Empty>Không có sự kiện khớp bộ lọc.</Empty>}
        </TableWrap>
      )}
      <p className="muted small">
        {list.items.length} sự kiện đã tải{list.hasMore ? ' (còn nữa)' : ''}.
      </p>
      {list.hasMore && (
        <button className="btn" disabled={list.loadingMore} onClick={list.loadMore}>
          {list.loadingMore ? 'Đang tải…' : 'Tải thêm'}
        </button>
      )}
    </>
  );
}

function TextField({ label, value, onChange }: { label: string; value: string | undefined; onChange: (v: string) => void }) {
  return (
    <label className="field">
      <span>{label}</span>
      <input value={value ?? ''} onChange={(e) => onChange(e.target.value)} spellCheck={false} autoComplete="off" />
    </label>
  );
}

function AuditRow({ e }: { e: AuditEvent }) {
  const [open, setOpen] = useState(false);
  const unverified = e.source.startsWith('node:') && e.verified === false;
  const enc = encodeURIComponent;
  return (
    <Fragment>
      <tr className={`result-${e.result}`}>
        <td>
          <button className="chip-x" aria-expanded={open} aria-label={open ? 'Thu gọn chi tiết' : 'Xem chi tiết'} onClick={() => setOpen((o) => !o)}>
            {open ? '▾' : '▸'}
          </button>
        </td>
        <td className="nowrap">{fmtTime(e.at)}</td>
        <td>
          {ACTION_LABELS[e.action] ?? e.action}
          <div className="muted small">
            <code>{e.action}</code>
          </div>
        </td>
        <td>
          <Badge kind={e.result === 'ok' ? 'ok' : e.result === 'denied' ? 'warn' : 'bad'}>{RESULT_LABELS[e.result] ?? e.result}</Badge>
          {unverified && (
            <Badge kind="warn" title="Sự kiện do node tự khai; serial/key_id không khớp cert CA đã cấp">
              chưa xác minh
            </Badge>
          )}
        </td>
        <td>
          {e.user ? <Link to={`/users/${enc(e.user)}`}>{e.user}</Link> : <span className="muted">-</span>}
          {e.actor_username && e.actor_username !== e.user && <div className="muted small">bởi {e.actor_username}</div>}
        </td>
        <td>
          {e.server ? <Link to={`/servers/by-name/${enc(e.server)}`}>{e.server}</Link> : <span className="muted">-</span>}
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
          <div className="muted small">{e.remote_addr}</div>
        </td>
      </tr>
      {open && (
        <tr className="detail-row">
          <td />
          <td colSpan={7}>
            <dl className="kv">
              <dt>ID sự kiện</dt>
              <dd>{e.id}</dd>
              <dt>Đối tượng</dt>
              <dd>
                {e.target_type} <code>{e.target_id}</code>
              </dd>
              <dt>Người thực hiện</dt>
              <dd>
                {e.actor_username || '-'} <code>{e.actor_sub}</code>
              </dd>
              {e.user_sub && (
                <>
                  <dt>Sub người dùng</dt>
                  <dd>
                    <code>{e.user_sub}</code>
                  </dd>
                </>
              )}
            </dl>
            <pre>{JSON.stringify(e.detail, null, 2)}</pre>
          </td>
        </tr>
      )}
    </Fragment>
  );
}

function ExportButton({ filter }: { filter: ReturnType<typeof resolveAuditFilter> }) {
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

  return (
    <>
      <button className="btn" disabled={busy} onClick={() => run()}>
        {busy ? 'Đang xuất…' : 'Xuất CSV'}
      </button>
      {(error || last) && (
        <div className="export-notice">
          <ErrorBox message={error} />
          {last && !error && (
            <Alert kind={last.truncated ? 'warn' : 'ok'}>
              Đã xuất {last.rows} dòng.
              {last.truncated && (
                <>
                  {' '}
                  <strong>Kết quả bị cắt</strong> (CA chỉ xuất tối đa {CSV_MAX_ROWS.toLocaleString('vi-VN')} dòng mỗi lần): file chưa gồm
                  toàn bộ sự kiện khớp bộ lọc.{' '}
                  {last.nextCursor ? (
                    <button className="btn btn-small" disabled={busy} onClick={() => run(last.nextCursor)}>
                      Xuất tiếp phần sau
                    </button>
                  ) : (
                    <>
                      Hãy thu hẹp khoảng thời gian rồi xuất lại, hoặc gọi API với <code>format=csv</code> và{' '}
                      <code>cursor</code> lấy từ header <code>X-SSHTrust-Next-Cursor</code> (trình duyệt không đọc được header này
                      khi CA chưa khai <code>Access-Control-Expose-Headers</code>).
                    </>
                  )}
                </>
              )}
            </Alert>
          )}
        </div>
      )}
    </>
  );
}
