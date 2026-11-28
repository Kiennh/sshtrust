import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import type { Grant } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog, RevokedCerts } from '../components/ConfirmDialog';
import { GrantForm, type GrantDraft } from '../components/GrantForm';
import { GrantSubject } from '../components/GrantSubject';
import { Alert, Badge, Empty, EnvBadge, ErrorBox, Field, ctl, FilterCard, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime } from '../lib/format';
import { buildMatrix } from '../lib/grantMatrix';
import {
  DEFAULT_PAGE_SIZE,
  PAGE_SIZES,
  countExpired,
  describePage,
  formatTarget,
  normalizeSubject,
  pageRange,
  pagerCursor,
  pagerFor,
  pagerIndex,
  pagerKey,
  pagerNext,
  pagerPrev,
  pagerStart,
  parseTypeParam,
  subjectFilter,
  subjectParams,
  type SubjectTypeChoice,
} from '../lib/grantList';
import { deleteConsequence, deleteFollowUp, subjectText, subjectView, viewText } from '../lib/grantSubject';
import { useAsync } from '../lib/useAsync';
import { validateSubject } from '../lib/validate';

export function GrantsPage() {
  const { api } = useAuth();
  const [sp, setSp] = useSearchParams();
  const view = sp.get('view') === 'subject' ? 'subject' : 'server';
  const servers = useAsync(() => api.listServers(), [api]);
  const [adding, setAdding] = useState<GrantDraft | null>(null);
  const [deleting, setDeleting] = useState<Grant | null>(null);
  const [version, setVersion] = useState(0);
  const refresh = () => setVersion((v) => v + 1);

  const setParams = (next: Record<string, string>) => setSp(new URLSearchParams(next), { replace: true });

  return (
    <>
      <PageHeader
        title="Quyền (Grants)"
        actions={
          <button className="btn btn-primary" disabled={!servers.data} onClick={() => setAdding({ serverId: sp.get('server') ?? undefined })}>
            <Icon name="plus" />
            <span className="ms-1">Thêm quyền</span>
          </button>
        }
      />
      <ul className="nav nav-tabs mb-3" role="tablist">
        <li className="nav-item" role="presentation">
          <button role="tab" aria-selected={view === 'server'} className={`nav-link${view === 'server' ? ' active' : ''}`} onClick={() => setParams({})}>
            Theo server
          </button>
        </li>
        <li className="nav-item" role="presentation">
          <button
            role="tab"
            aria-selected={view === 'subject'}
            className={`nav-link${view === 'subject' ? ' active' : ''}`}
            onClick={() => setParams({ view: 'subject' })}
          >
            Theo người dùng / nhóm / thiết bị
          </button>
        </li>
      </ul>
      <ErrorBox message={servers.error} onRetry={servers.reload} />
      {servers.loading && !servers.data && <Loading />}
      {servers.data &&
        (view === 'server' ? (
          <ByServer
            servers={servers.data}
            serverId={sp.get('server') ?? ''}
            onSelect={(id) => setParams(id ? { server: id } : {})}
            version={version}
            onAdd={setAdding}
            onDelete={setDeleting}
          />
        ) : (
          <BySubject
            type={parseTypeParam(sp.get('type'), sp.get('subject'))}
            subject={sp.get('subject') ?? ''}
            onChange={(type, subject) => setParams(subjectParams(type, subject))}
            version={version}
            onDelete={setDeleting}
          />
        ))}
      {adding && servers.data && (
        <GrantForm
          servers={servers.data}
          draft={adding}
          onClose={(created) => {
            setAdding(null);
            if (created) refresh();
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title="Xóa quyền"
          danger
          confirmLabel="Xóa quyền"
          run={async () => {
            const r = await api.deleteGrant(deleting.id);
            return <RevokedCerts n={r.revoked_certs} prefix="Đã xóa quyền." />;
          }}
          onClose={(done) => {
            setDeleting(null);
            if (done) refresh();
          }}
        >
          <p>
            Xóa quyền: <strong>{subjectText(deleting)}</strong> vào <code>{deleting.principal}</code> (server {deleting.server}, account{' '}
            {deleting.account}).
          </p>
          <ul>
            <li>{deleteConsequence(deleting)}</li>
            <li>{deleteFollowUp(deleting.subject_type)}</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}

function ByServer({
  servers,
  serverId,
  onSelect,
  version,
  onAdd,
  onDelete,
}: {
  servers: import('../api/types').Server[];
  serverId: string;
  onSelect: (id: string) => void;
  version: number;
  onAdd: (d: GrantDraft) => void;
  onDelete: (g: Grant) => void;
}) {
  const { api } = useAuth();
  const server = servers.find((s) => s.id === serverId);
  const grants = useAsync(() => (server ? api.listGrants({ server_id: server.id }) : Promise.resolve([] as Grant[])), [api, server?.id, version]);
  const matrix = useMemo(() => (server && grants.data ? buildMatrix(server, grants.data) : null), [server, grants.data]);

  return (
    <>
      <FilterCard>
        <Field label="Server" className="col-md-6">
          <select className="form-select" value={serverId} onChange={(e) => onSelect(e.target.value)}>
            <option value="">- chọn server -</option>
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.env})
              </option>
            ))}
          </select>
        </Field>
      </FilterCard>
      {!server && <Empty>Chọn một server để xem ma trận quyền (account x chủ thể).</Empty>}
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {server && grants.loading && !grants.data && <Loading />}
      {server && matrix && (
        <>
          <p>
            <Link to={`/servers/${server.id}`}>{server.name}</Link> <EnvBadge env={server.env} />{' '}
            <span className="text-secondary">
              {server.hostname}:{server.port}
            </span>
          </p>
          {matrix.rows.length === 0 ? (
            <Empty>Server chưa có account. Thêm account ở trang chi tiết server.</Empty>
          ) : matrix.subjects.length === 0 ? (
            <>
              <Empty>Chưa có quyền nào trên server này.</Empty>
              <MatrixAddRow server={server} onAdd={onAdd} />
            </>
          ) : (
            <TableWrap>
              <table className={`${TABLE_CLASS} matrix`}>
                <thead>
                  <tr>
                    <th>Account</th>
                    {matrix.subjects.map((s) => (
                      <th key={s.key}>
                        <GrantSubject view={s.view} />
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {matrix.rows.map((r) => (
                    <tr key={r.account}>
                      <th scope="row">
                        <code>{r.account}</code> {r.account === 'root' && <Badge kind="bad">root</Badge>}
                      </th>
                      {r.cells.map((g, i) => {
                        const s = matrix.subjects[i]!;
                        return (
                          <td key={s.key} className={g?.expired ? 'dim' : undefined}>
                            {g ? (
                              <button
                                className="btn btn-sm cell cell-on"
                                title={`${subjectText(g)}: ${g.reason || 'không có lý do'} - cấp bởi ${g.created_by} lúc ${fmtTime(g.created_at)}. Bấm để xóa.`}
                                onClick={() => onDelete(g)}
                              >
                                {g.expired ? 'hết hạn' : g.expires_at ? `đến ${fmtTime(g.expires_at)}` : '✓'}
                              </button>
                            ) : (
                              <button
                                className="btn btn-sm btn-outline-secondary cell cell-off"
                                aria-label={`Cấp ${viewText(s.view)} vào ${r.account}`}
                                title="Cấp quyền"
                                onClick={() =>
                                  onAdd({
                                    serverId: server.id,
                                    account: r.account,
                                    subjectType: s.type,
                                    subject: s.subject,
                                  })
                                }
                              >
                                +
                              </button>
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
          <p className="text-secondary small">✓ = có quyền (bấm để xóa); + = chưa có (bấm để cấp). Quyền hết hạn bị làm mờ.</p>
        </>
      )}
    </>
  );
}

function MatrixAddRow({ server, onAdd }: { server: import('../api/types').Server; onAdd: (d: GrantDraft) => void }) {
  return (
    <button className="btn" onClick={() => onAdd({ serverId: server.id })}>
      Cấp quyền đầu tiên
    </button>
  );
}

function BySubject({
  type,
  subject,
  onChange,
  version,
  onDelete,
}: {
  type: SubjectTypeChoice;
  subject: string;
  onChange: (type: SubjectTypeChoice, subject: string) => void;
  version: number;
  onDelete: (g: Grant) => void;
}) {
  const { api } = useAuth();
  const users = useAsync(() => api.listUsers(), [api]);
  const [draftType, setDraftType] = useState<SubjectTypeChoice>(type);
  const [draft, setDraft] = useState(subject);
  const [err, setErr] = useState<string | undefined>();
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);
  // Đồng bộ ô nhập khi URL đổi từ ngoài (bấm tab, link từ trang người dùng).
  useEffect(() => {
    setDraftType(type);
    setDraft(subject);
    setErr(undefined);
  }, [type, subject]);

  const subjectError = subject !== '' ? (type === '' ? 'Chọn loại chủ thể.' : validateSubject(type, subject)) : null;
  const single = subject !== '' && subjectError === null;

  // Phân trang phía CA theo con trỏ: đổi bộ lọc hoặc kích thước trang => về trang đầu (cursor cũ không dùng lại được).
  const key = pagerKey(type, subject, pageSize);
  const [pagerRaw, setPager] = useState(() => pagerStart(key));
  const pager = pagerFor(pagerRaw, key);
  const index = pagerIndex(pager);
  const cursor = pagerCursor(pager);
  const grants = useAsync(
    () => (subjectError === null ? api.listGrantsPage(subjectFilter(type, subject), { limit: pageSize, cursor }) : Promise.resolve(null)),
    [api, key, cursor, version],
  );
  const page = grants.data;
  // Sau khi xóa hết quyền ở trang cuối, lùi về trang trước thay vì để trang trống.
  useEffect(() => {
    if (page && !grants.loading && page.items.length === 0 && index > 0) setPager(pagerPrev(pager));
  }, [page, grants.loading]);

  return (
    <>
      <FilterCard
        onSubmit={(e) => {
          e.preventDefault();
          const s = normalizeSubject(draftType, draft);
          const msg = s === '' ? null : draftType === '' ? 'Chọn loại chủ thể trước khi nhập tên.' : validateSubject(draftType, s);
          setErr(msg ?? undefined);
          if (!msg) onChange(draftType, s);
        }}
      >
        <Field label="Loại" className="col-md-3">
          <select
            className="form-select"
            value={draftType}
            onChange={(e) => {
              const t = e.target.value as SubjectTypeChoice;
              setDraftType(t);
              if (t === '') setDraft('');
              setErr(undefined);
            }}
          >
            <option value="">Tất cả</option>
            <option value="user">Người dùng</option>
            <option value="group">Nhóm (group Keycloak)</option>
            <option value="role">Role (realm role Keycloak)</option>
            <option value="device">Thiết bị</option>
          </select>
        </Field>
        <Field
          label={
            draftType === 'group'
              ? 'Tên nhóm, ngay dưới /ssh/ (tùy chọn)'
              : draftType === 'role'
                ? 'Tên realm role (tùy chọn)'
              : draftType === 'user'
                ? 'Username (tùy chọn)'
                : draftType === 'device'
                  ? 'ID thiết bị, 32 ký tự hex (tùy chọn)'
                  : 'Chủ thể (tùy chọn)'
          }
          error={err}
          className="col-md-7"
        >
          <input
            className={ctl(err)}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            list={draftType === 'user' ? 'subj-users' : undefined}
            placeholder={draftType === '' ? 'Để trống để xem mọi chủ thể; chọn loại để lọc theo tên chính xác' : 'Để trống để xem mọi chủ thể của loại này'}
            disabled={draftType === ''}
            spellCheck={false}
          />
          <datalist id="subj-users">
            {users.data?.map((u) => (
              <option key={u.sub} value={u.username} />
            ))}
          </datalist>
        </Field>
        <div className="col-md-2">
          <button className="btn btn-primary w-100">Xem</button>
        </div>
      </FilterCard>
      {type === 'user' && single && (
        <p className="text-secondary small">
          Chỉ gồm quyền cấp trực tiếp cho username này. Quyền cấp cho thiết bị của người dùng lọc ở loại "Thiết bị"; quyền theo nhóm hoặc role
          Keycloak xem ở <Link to={`/users/${encodeURIComponent(subject)}`}>trang người dùng</Link> (cert còn hạn) hoặc tìm theo nhóm/role.
        </p>
      )}
      {type === 'device' && single && (
        <p className="text-secondary small">Chỉ gồm quyền cấp riêng cho thiết bị này: chỉ cert cấp cho đúng thiết bị này mang các principal đó.</p>
      )}
      {subjectError && <Alert kind="warn">{subjectError}</Alert>}
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {subjectError === null && grants.loading && !page && <Loading />}
      {subjectError === null && page && (
        <>
          <p className="text-secondary small" data-testid="grants-total">
            {describePage(pageRange(index, pageSize, page.items.length), page.total)}
            {countExpired(page.items) > 0 && <> ({countExpired(page.items)} đã hết hạn trên trang này)</>}
          </p>
          {page.items.length === 0 ? (
            <Empty>
              {single
                ? 'Không có quyền nào cấp cho chủ thể này.'
                : type === ''
                  ? 'Chưa có quyền nào được cấp.'
                  : `Chưa có quyền nào cấp cho ${type === 'user' ? 'người dùng' : type === 'group' ? 'nhóm' : type === 'role' ? 'role' : 'thiết bị'}.`}
            </Empty>
          ) : (
            <div className={grants.loading ? 'opacity-50' : undefined} aria-busy={grants.loading}>
              <GrantsTable grants={page.items} onDelete={onDelete} />
            </div>
          )}
          <div className="d-flex flex-wrap align-items-center gap-2 mb-3">
            <button className="btn" disabled={index === 0 || grants.loading} onClick={() => setPager(pagerPrev(pager))}>
              Trước
            </button>
            <button className="btn" disabled={!page.nextCursor || grants.loading} onClick={() => setPager(pagerNext(pager, page.nextCursor))}>
              Sau
            </button>
            <span className="text-secondary small">Trang {index + 1}</span>
            <label className="ms-auto d-flex align-items-center gap-2">
              <span className="text-secondary small">Mỗi trang</span>
              <select
                className="form-select form-select-sm w-auto"
                aria-label="Số quyền mỗi trang"
                value={pageSize}
                onChange={(e) => setPageSize(Number(e.target.value))}
              >
                {PAGE_SIZES.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </>
      )}
    </>
  );
}

function GrantsTable({ grants, onDelete }: { grants: Grant[]; onDelete: (g: Grant) => void }) {
  return (
    <TableWrap>
      <table className={TABLE_CLASS}>
        <thead>
          <tr>
            <th title="account:server">Account:Server</th>
            <th>Được cấp cho</th>
            <th>Hạn</th>
            <th>Lý do</th>
            <th>Cấp bởi</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {grants.map((g) => (
            <tr key={g.id} className={g.expired ? 'dim' : undefined}>
              <td title={formatTarget(g)}>
                <code>{g.account}</code>:<Link to={`/servers/${g.server_id}`}>{g.server}</Link>{' '}
                {g.account === 'root' && <Badge kind="bad">root</Badge>}
              </td>
              <td>
                <GrantSubject view={subjectView(g)} />
              </td>
              <td>
                {g.expires_at ? fmtTime(g.expires_at) : 'không hết hạn'} {g.expired && <Badge kind="bad">hết hạn</Badge>}
              </td>
              <td>{g.reason}</td>
              <td>
                {g.created_by}
                <div className="text-secondary small">{fmtTime(g.created_at)}</div>
              </td>
              <td>
                <button className="btn btn-sm btn-outline-danger" onClick={() => onDelete(g)}>
                  Xóa
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}
