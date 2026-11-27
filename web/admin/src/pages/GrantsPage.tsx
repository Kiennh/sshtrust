import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import type { Grant } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog, RevokedCerts } from '../components/ConfirmDialog';
import { GrantForm, type GrantDraft } from '../components/GrantForm';
import { Alert, Badge, Empty, EnvBadge, ErrorBox, Field, ctl, FilterCard, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime } from '../lib/format';
import { buildMatrix } from '../lib/grantMatrix';
import { groupGrantsBySubject, parseTypeParam, subjectFilter, subjectParams, type SubjectTypeChoice } from '../lib/grantsBySubject';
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
            Theo người dùng / nhóm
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
            Xóa quyền:{' '}
            <strong>
              {deleting.subject_type === 'user' ? 'người dùng' : 'nhóm'} {deleting.subject}
            </strong>{' '}
            vào <code>{deleting.principal}</code> (server {deleting.server}, account {deleting.account}).
          </p>
          <ul>
            <li>
              {deleting.subject_type === 'user'
                ? `Chỉ cert còn hạn của ${deleting.subject} mang principal này bị thu hồi.`
                : `Cert còn hạn mang principal này của MỌI người dùng cấp từ quyền nhóm bị thu hồi (đưa vào KRL).`}
            </li>
            <li>Người dùng xin cert mới sẽ không còn principal này (trừ khi có quyền khác cùng principal).</li>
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
                        {s.type === 'user' ? <Link to={`/users/${encodeURIComponent(s.subject)}`}>{s.subject}</Link> : <>nhóm {s.subject}</>}
                        <div className="text-secondary small">{s.type === 'user' ? 'người dùng' : 'nhóm'}</div>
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
                                title={`${g.reason || 'không có lý do'} - cấp bởi ${g.created_by} lúc ${fmtTime(g.created_at)}. Bấm để xóa.`}
                                onClick={() => onDelete(g)}
                              >
                                {g.expired ? 'hết hạn' : g.expires_at ? `đến ${fmtTime(g.expires_at)}` : '✓'}
                              </button>
                            ) : (
                              <button
                                className="btn btn-sm btn-outline-secondary cell cell-off"
                                aria-label={`Cấp ${s.subject} vào ${r.account}`}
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
  // Đồng bộ ô nhập khi URL đổi từ ngoài (bấm tab, link từ trang người dùng).
  useEffect(() => {
    setDraftType(type);
    setDraft(subject);
    setErr(undefined);
  }, [type, subject]);

  const subjectError = subject !== '' ? (type === '' ? 'Chọn loại chủ thể.' : validateSubject(type, subject)) : null;
  const single = subject !== '' && subjectError === null;
  const grants = useAsync(
    () => (subjectError === null ? api.listGrants(subjectFilter(type, subject)) : Promise.resolve([] as Grant[])),
    [api, type, subject, version],
  );
  const grouped = useMemo(() => (grants.data ? groupGrantsBySubject(grants.data) : null), [grants.data]);

  return (
    <>
      <FilterCard
        onSubmit={(e) => {
          e.preventDefault();
          const s = draft.trim();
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
            <option value="group">Nhóm (role)</option>
          </select>
        </Field>
        <Field
          label={draftType === 'group' ? 'Tên role/nhóm (tùy chọn)' : draftType === 'user' ? 'Username (tùy chọn)' : 'Chủ thể (tùy chọn)'}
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
          Chỉ gồm quyền cấp trực tiếp cho username này. Quyền theo nhóm Keycloak xem ở{' '}
          <Link to={`/users/${encodeURIComponent(subject)}`}>trang người dùng</Link> (cert còn hạn) hoặc tìm theo nhóm.
        </p>
      )}
      {subjectError && <Alert kind="warn">{subjectError}</Alert>}
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {subjectError === null && grants.loading && !grants.data && <Loading />}
      {subjectError === null && grouped && (
        <>
          <p className="text-secondary small" data-testid="grants-total">
            {grouped.total} quyền
            {!single && <> cho {grouped.groups.length} chủ thể</>}
            {grouped.expired > 0 && <> ({grouped.expired} đã hết hạn)</>}.
          </p>
          {grouped.total === 0 ? (
            <Empty>
              {single
                ? 'Không có quyền nào cấp cho chủ thể này.'
                : type === ''
                  ? 'Chưa có quyền nào được cấp.'
                  : `Chưa có quyền nào cấp cho ${type === 'user' ? 'người dùng' : 'nhóm'}.`}
            </Empty>
          ) : single ? (
            <GrantsTable grants={grouped.groups[0]?.grants ?? []} onDelete={onDelete} />
          ) : (
            grouped.groups.map((grp) => (
              <section key={grp.key} className="mb-3">
                <h3 className="h5 mb-2">
                  {grp.type === 'user' ? (
                    <>
                      <Link to={`/users/${encodeURIComponent(grp.subject)}`}>{grp.subject}</Link> <span className="text-secondary small">người dùng</span>
                    </>
                  ) : (
                    <>
                      nhóm {grp.subject} <span className="text-secondary small">role</span>
                    </>
                  )}{' '}
                  <Badge>{grp.grants.length} quyền</Badge>
                  {grp.expired > 0 && (
                    <>
                      {' '}
                      <Badge kind="bad">{grp.expired} hết hạn</Badge>
                    </>
                  )}
                </h3>
                <GrantsTable grants={grp.grants} onDelete={onDelete} />
              </section>
            ))
          )}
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
            <th>Server</th>
            <th>Account</th>
            <th>Hạn</th>
            <th>Lý do</th>
            <th>Cấp bởi</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {grants.map((g) => (
            <tr key={g.id} className={g.expired ? 'dim' : undefined}>
              <td>
                <Link to={`/servers/${g.server_id}`}>{g.server}</Link>
              </td>
              <td>
                <code>{g.account}</code>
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
