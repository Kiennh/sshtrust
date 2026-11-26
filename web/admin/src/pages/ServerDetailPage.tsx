import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog, RevokedCerts } from '../components/ConfirmDialog';
import { ServerForm } from '../components/ServerForm';
import { Alert, Badge, Empty, EnvBadge, ErrorBox, Loading, TableWrap } from '../components/ui';
import { fmtTime } from '../lib/format';
import { useAsync } from '../lib/useAsync';
import { serverToRequest, validateAccount } from '../lib/validate';
import { errorMessage } from '../api/client';

/** /servers/by-name/:name: tra id từ danh sách (audit chỉ có tên server) rồi chuyển trang. */
export function ServerByName() {
  const { name = '' } = useParams();
  const { api } = useAuth();
  const navigate = useNavigate();
  const r = useAsync(async () => {
    const s = (await api.listServers()).find((x) => x.name === name);
    if (s) navigate(`/servers/${s.id}`, { replace: true });
    return s ?? null;
  }, [api, name]);
  if (r.error) return <ErrorBox message={r.error} onRetry={r.reload} />;
  if (r.data === null) {
    return (
      <Alert kind="warn">
        Không còn server tên <code>{name}</code> (có thể đã bị xóa). <Link to={`/audit?server=${encodeURIComponent(name)}`}>Xem log của server này</Link>.
      </Alert>
    );
  }
  return <Loading />;
}

export function ServerDetailPage() {
  const { id = '' } = useParams();
  const { api } = useAuth();
  const navigate = useNavigate();
  const srv = useAsync(() => api.getServer(id), [api, id]);
  const grants = useAsync(() => api.listGrants({ server_id: id }), [api, id]);
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [newAccount, setNewAccount] = useState('');
  const [accountErr, setAccountErr] = useState<string | undefined>();
  const [adding, setAdding] = useState(false);
  const [notice, setNotice] = useState<string | undefined>();

  const s = srv.data;

  async function addAccount(ev: FormEvent) {
    ev.preventDefault();
    if (!s) return;
    const a = newAccount.trim();
    const msg = validateAccount(a, s.accounts);
    setAccountErr(msg ?? undefined);
    if (msg) return;
    setAdding(true);
    try {
      await api.updateServer(s.id, serverToRequest(s, { accounts: [...s.accounts, a] }));
      setNewAccount('');
      setNotice(undefined);
      srv.reload();
    } catch (e) {
      setAccountErr(errorMessage(e));
    } finally {
      setAdding(false);
    }
  }

  if (srv.error) return <ErrorBox message={srv.error} onRetry={srv.reload} />;
  if (!s) return <Loading />;

  return (
    <>
      <p className="crumbs">
        <Link to="/servers">Servers</Link> / {s.name}
      </p>
      <div className="page-head">
        <h1>
          {s.name} <EnvBadge env={s.env} />
        </h1>
        <div className="actions">
          <Link className="btn" to={`/grants?server=${s.id}`}>
            Quản lý quyền
          </Link>
          <Link className="btn" to={`/audit?server=${encodeURIComponent(s.name)}`}>
            Log truy cập
          </Link>
          <Link className="btn" to={`/certs?server=${encodeURIComponent(s.name)}`}>
            Chứng chỉ
          </Link>
          <button className="btn" onClick={() => setEditing(true)}>
            Sửa
          </button>
          <button className="btn btn-danger" onClick={() => setDeleting(true)}>
            Xóa server
          </button>
        </div>
      </div>
      {notice && <Alert kind="ok">{notice}</Alert>}
      <dl className="kv">
        <dt>Hostname</dt>
        <dd>
          {s.hostname}:{s.port}
        </dd>
        <dt>Mô tả</dt>
        <dd>{s.description || <span className="muted">-</span>}</dd>
        <dt>Node client</dt>
        <dd>{s.node_client || <span className="muted">chưa gán</span>}</dd>
        <dt>ID</dt>
        <dd>
          <code>{s.id}</code>
        </dd>
        <dt>Tạo / cập nhật</dt>
        <dd>
          {fmtTime(s.created_at)} / {fmtTime(s.updated_at)}
        </dd>
      </dl>

      <h2>Account đăng nhập</h2>
      <p className="muted small">
        Principal của mỗi account là <code>{s.name}:&lt;account&gt;</code>. Bớt account sẽ xóa quyền của account đó và thu hồi
        cert đang chạy mang principal này.
      </p>
      <ul className="chips">
        {s.accounts.map((a) => (
          <li key={a} className="chip">
            <code>{a}</code>
            {a === 'root' && <Badge kind="bad">root</Badge>}
            <button className="chip-x" aria-label={`Bớt account ${a}`} title="Bớt account" onClick={() => setRemoving(a)}>
              ×
            </button>
          </li>
        ))}
        {s.accounts.length === 0 && <li className="muted">Chưa có account.</li>}
      </ul>
      <form className="inline-form" onSubmit={addAccount} noValidate>
        <label className="field">
          <span>Thêm account</span>
          <input value={newAccount} onChange={(e) => setNewAccount(e.target.value)} spellCheck={false} placeholder="ubuntu" />
        </label>
        <button className="btn btn-primary" disabled={adding || !newAccount.trim()}>
          {adding ? 'Đang thêm…' : 'Thêm'}
        </button>
      </form>
      {accountErr && <small className="field-error">{accountErr}</small>}

      <h2>Quyền trên server này</h2>
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {grants.data && (
        <TableWrap>
          <table>
            <thead>
              <tr>
                <th>Account</th>
                <th>Chủ thể</th>
                <th>Hạn</th>
                <th>Lý do</th>
              </tr>
            </thead>
            <tbody>
              {grants.data.map((g) => (
                <tr key={g.id} className={g.expired ? 'dim' : undefined}>
                  <td>
                    <code>{g.account}</code>
                  </td>
                  <td>
                    {g.subject_type === 'user' ? (
                      <Link to={`/users/${encodeURIComponent(g.subject)}`}>{g.subject}</Link>
                    ) : (
                      <>nhóm {g.subject}</>
                    )}
                  </td>
                  <td>{g.expires_at ? fmtTime(g.expires_at) : 'không hết hạn'} {g.expired && <Badge kind="bad">hết hạn</Badge>}</td>
                  <td>{g.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {grants.data.length === 0 && <Empty>Chưa có quyền nào.</Empty>}
        </TableWrap>
      )}

      {editing && (
        <ServerForm
          server={s}
          onClose={(changed) => {
            setEditing(false);
            if (changed) {
              setNotice('Đã lưu thay đổi.');
              srv.reload();
            }
          }}
        />
      )}
      {removing && (
        <ConfirmDialog
          title={`Bớt account ${removing}`}
          danger
          confirmLabel="Bớt account"
          run={async () => {
            const r = await api.updateServer(s.id, serverToRequest(s, { accounts: s.accounts.filter((x) => x !== removing) }));
            return <RevokedCerts n={r.revoked_certs} prefix={`Đã bớt account ${r.removed_accounts.join(', ') || removing}.`} />;
          }}
          onClose={(done) => {
            setRemoving(null);
            if (done) {
              srv.reload();
              grants.reload();
            }
          }}
        >
          <p>
            Bớt account <code>{removing}</code> khỏi server <strong>{s.name}</strong>.
          </p>
          <ul>
            <li>Mọi quyền (grant) vào <code>{s.name}:{removing}</code> bị xóa.</li>
            <li>
              Mọi cert còn hạn mang principal <code>{s.name}:{removing}</code> bị thu hồi (đưa vào KRL) - người dùng đang
              đăng nhập bằng cert đó sẽ mất truy cập.
            </li>
          </ul>
        </ConfirmDialog>
      )}
      {deleting && (
        <ConfirmDialog
          title={`Xóa server ${s.name}`}
          danger
          confirmText={s.name}
          confirmLabel="Xóa server"
          run={async () => {
            const r = await api.deleteServer(s.id);
            return <RevokedCerts n={r.revoked_certs} prefix={`Đã xóa server ${s.name}.`} />;
          }}
          onClose={(done) => {
            setDeleting(false);
            if (done) navigate('/servers', { replace: true });
          }}
        >
          <p>
            Xóa vĩnh viễn server <strong>{s.name}</strong> ({s.hostname}:{s.port}, môi trường {s.env}).
          </p>
          <ul>
            <li>Toàn bộ quyền (grant) vào server này bị xóa ({grants.data ? grants.data.length : '?'} quyền hiện có).</li>
            <li>Mọi cert còn hạn mang principal <code>{s.name}:*</code> bị thu hồi (đưa vào KRL).</li>
            <li>Không hoàn tác được; tên server có thể bị tạo lại nhưng quyền cũ không khôi phục.</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
