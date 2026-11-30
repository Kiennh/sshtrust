import { useState, type FormEvent } from 'react';
import { CANCELLED, useDangerous } from '../lib/useDangerous';
import { accountsAdded } from '../lib/dangerous';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { useFeatures } from '../auth/useFeatures';
import { ConfirmDialog, RevokedCerts, type ConfirmOutcome } from '../components/ConfirmDialog';
import { InstallCard } from '../components/InstallCard';
import { NodePinnedBadge } from '../components/NodePinnedBadge';
import { SecretField } from '../components/SecretField';
import { GrantSubject } from '../components/GrantSubject';
import { ServerForm } from '../components/ServerForm';
import { ServerTagsCard } from '../components/ServerTagsCard';
import { Alert, Badge, Crumbs, Datagrid, DataItem, Empty, EnvBadge, ErrorBox, Field, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap, ctl } from '../components/ui';
import { describeRevokedHostCerts } from '../lib/hostCerts';
import { canRotateNodeSecret, describeCancelledSessions } from '../lib/nodeSecret';
import { describeOldSecretStatus, describeRotatedSecretPurgeFailed } from '../lib/rotatedSecret';
import { describeClientRemoval } from '../lib/provision';
import { fmtTime } from '../lib/format';
import { subjectView } from '../lib/grantSubject';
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
  const { features } = useFeatures();
  const grants = useAsync(() => api.listGrants({ server_id: id }), [api, id]);
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [newAccount, setNewAccount] = useState('');
  const [accountErr, setAccountErr] = useState<string | undefined>();
  const [adding, setAdding] = useState(false);
  const [notice, setNotice] = useState<string | undefined>();
  const addDanger = useDangerous('server-accounts');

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
      // Thêm account mới là thao tác nguy hiểm (0.10.0): token nâng quyền/đăng nhập gần đây, form giữ nguyên.
      const req = serverToRequest(s, { accounts: [...s.accounts, a] });
      const r = await addDanger.run(() => api.updateServer(s.id, req, { dangerous: accountsAdded(s.accounts, req.accounts) }));
      if (r === CANCELLED) return;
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
      <PageHeader
        pretitle={<Crumbs parent={{ to: '/servers', label: 'Servers' }} current={s.name} />}
        title={
          <>
            {s.name} <EnvBadge env={s.env} />
          </>
        }
        actions={
          <>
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
            {canRotateNodeSecret(features, s) && (
              <button className="btn btn-outline-warning" onClick={() => setRotating(true)}>
                Tạo lại secret
              </button>
            )}
            <button className="btn btn-outline-danger" onClick={() => setDeleting(true)}>
              Xóa server
            </button>
          </>
        }
      />
      {notice && <Alert kind="ok">{notice}</Alert>}
      <div className="card mb-3">
        <div className="card-body">
          <Datagrid>
            <DataItem title="Hostname">
              {s.hostname}:{s.port}
            </DataItem>
            <DataItem title="Địa chỉ kết nối">
              {s.address ? (
                <>
                  {s.address}
                  <div className="form-hint">Client nối tới địa chỉ này; host certificate vẫn ký hostname.</div>
                </>
              ) : (
                <span className="text-secondary">trống (nối thẳng hostname)</span>
              )}
            </DataItem>
            <DataItem title="Mô tả">{s.description || <span className="text-secondary">-</span>}</DataItem>
            <DataItem title="Node client">
              {s.node_client ? (
                <>
                  {s.node_client}
                  <NodePinnedBadge server={s} />
                </>
              ) : (
                <span className="text-secondary">chưa gán</span>
              )}
            </DataItem>
            <DataItem title="ID">
              <code>{s.id}</code>
            </DataItem>
            <DataItem title="Tạo / cập nhật">
              {fmtTime(s.created_at)} / {fmtTime(s.updated_at)}
            </DataItem>
          </Datagrid>
        </div>
      </div>

      <InstallCard server={s} onEdit={() => setEditing(true)} />
      {addDanger.dialog}

      <h2 className="h3 mt-4 mb-3">Account đăng nhập</h2>
      <div className="card mb-3">
        <div className="card-body">
          <p className="text-secondary small">
            Principal của mỗi account là <code>{s.name}:&lt;account&gt;</code>. Bớt account sẽ xóa quyền của account đó và thu
            hồi cert đang chạy mang principal này.
          </p>
          <ul className="tags-list list-unstyled mb-3 p-0">
            {s.accounts.map((a) => (
              <li key={a} className="tag">
                <code>{a}</code>
                {a === 'root' && <Badge kind="bad">root</Badge>}
                <button type="button" className="btn-close" aria-label={`Bớt account ${a}`} title="Bớt account" onClick={() => setRemoving(a)} />
              </li>
            ))}
            {s.accounts.length === 0 && <li className="text-secondary">Chưa có account.</li>}
          </ul>
          <form className="row g-2 align-items-end" onSubmit={addAccount} noValidate>
            <Field label="Thêm account" error={accountErr} className="col-sm-6 col-md-4">
              <input
                className={ctl(accountErr)}
                value={newAccount}
                onChange={(e) => setNewAccount(e.target.value)}
                spellCheck={false}
                placeholder="ubuntu"
              />
            </Field>
            <div className="col-auto">
              <button className="btn btn-primary" disabled={adding || !newAccount.trim()}>
                <Icon name="plus" />
                <span className="ms-1">{adding ? 'Đang thêm…' : 'Thêm'}</span>
              </button>
            </div>
          </form>
        </div>
      </div>

      <ServerTagsCard server={s} onChanged={srv.reload} />

      <h2 className="h3 mt-4 mb-3">Quyền trên server này</h2>
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {grants.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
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
                    <GrantSubject view={subjectView(g)} />
                  </td>
                  <td>{g.expires_at ? fmtTime(g.expires_at) : 'không hết hạn'} {g.expired && <Badge kind="bad">hết hạn</Badge>}</td>
                  <td>{g.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {grants.data.length === 0 && <Empty>Chưa có quyền nào nhắm đúng server này.</Empty>}
        </TableWrap>
      )}
      <p className="text-secondary small">
        Chỉ gồm quyền nhắm đúng server này; quyền qua nhóm server hoặc tag phủ server xem ở <Link to="/grants?view=subject">trang Quyền</Link> (lọc theo mục tiêu).
      </p>

      {editing && (
        <ServerForm
          server={s}
          onClose={(changed, info) => {
            setEditing(false);
            if (changed) {
              const hostCerts = describeRevokedHostCerts(info?.revokedHosts);
              setNotice(hostCerts ? `Đã lưu thay đổi. ${hostCerts}` : 'Đã lưu thay đổi.');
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
          reauthOnDemand="server-accounts"
          run={async (retry) => {
            const r = await api.updateServer(s.id, serverToRequest(s, { accounts: s.accounts.filter((x) => x !== removing) }), { dangerous: retry === true });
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
      {rotating && (
        <ConfirmDialog
          title={`Tạo lại secret của node ${s.node_client}`}
          danger
          confirmText={s.name}
          reauth="node-secret-rotate"
          keycloak="clients"
          confirmLabel="Tạo lại secret"
          run={async () => {
            const r = await api.rotateNodeClientSecret(s.id);
            // Secret mới chỉ nằm trong ReactNode này (state của hộp thoại): đóng hộp thoại hoặc rời trang là mất.
            const purgeWarning = describeRotatedSecretPurgeFailed(r);
            const out: ConfirmOutcome = {
              outcome: true,
              // Cảnh báo purge nằm cùng hộp kết quả với secret mới (không tự ẩn), nên nâng cả hộp lên kiểu nguy hiểm.
              kind: purgeWarning ? 'error' : 'warn',
              node: (
                <>
                  {purgeWarning && (
                    <p className="mb-2">
                      <strong>Cảnh báo bảo mật:</strong> {purgeWarning}
                    </p>
                  )}
                  <p className="mb-2">
                    Đã tạo secret mới cho client <code>{r.node_client}</code>. {describeOldSecretStatus(r)} {describeCancelledSessions(r)}
                  </p>
                  {describeRevokedHostCerts(r.revoked_host_certs) && <p className="mb-2">{describeRevokedHostCerts(r.revoked_host_certs)}</p>}
                  <p className="mb-2">
                    <strong>Secret chỉ hiện một lần</strong>: đóng hộp thoại này là mất, CA không lưu. Hãy cập nhật vào file secret
                    của node trên server (mặc định <code>/etc/sshtrust/node-client-secret</code>) rồi khởi động lại{' '}
                    <code>sshtrust-node</code>, hoặc tạo lệnh cài mới ở mục "Cài node" (lệnh đó dùng secret mới).
                  </p>
                  <SecretField label="Client secret mới" secret={r.node_client_secret} />
                </>
              ),
            };
            return out;
          }}
          onClose={() => setRotating(false)}
        >
          <p>
            Tạo lại secret của client Keycloak <code>{s.node_client}</code> cho server <strong>{s.name}</strong> ({s.hostname}:{s.port}).
          </p>
          <ul>
            <li>
              Secret cũ mất hiệu lực <strong>NGAY</strong>.
            </li>
            <li>
              Node đang chạy trên server này sẽ <strong>ngừng đồng bộ</strong> (KRL, principals, cert máy chủ) với CA cho tới khi bạn
              cài lại hoặc cập nhật secret mới vào node.
            </li>
            <li>Mọi lệnh cài chưa dùng của server này bị hủy.</li>
            <li>
              Host certificate còn hạn do client này xin bị thu hồi ngay (đưa vào KRL của Host CA). Node xin cert mới ở lần gia hạn kế.
            </li>
            <li>
              Chỉ áp dụng cho client do SSHTrust tạo cho đúng server này; client tạo tay trên Keycloak sẽ bị CA từ chối. Cần quyền{' '}
              <code>manage-clients</code> trên Keycloak.
            </li>
          </ul>
        </ConfirmDialog>
      )}
      {deleting && (
        <ConfirmDialog
          title={`Xóa server ${s.name}`}
          danger
          confirmText={s.name}
          reauth="server-delete"
          keycloak="clients"
          confirmLabel="Xóa server"
          run={async () => {
            const r = await api.deleteServer(s.id);
            const kc = describeClientRemoval(r);
            const out: ConfirmOutcome = {
              outcome: true,
              kind: kc?.kind ?? 'ok',
              node: (
                <>
                  <RevokedCerts n={r.revoked_certs} hosts={r.revoked_host_certs} prefix={`Đã xóa server ${s.name}.`} />
                  {kc && (
                    <div className="mt-2">
                      <strong>{kc.kind === 'warn' ? 'Client Keycloak chưa được xóa: ' : 'Client Keycloak: '}</strong>
                      {kc.text}
                    </div>
                  )}
                </>
              ),
            };
            return out;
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
            <li>
              Host certificate còn hạn mang hostname của server (<code>{s.hostname}</code>), hoặc do client node của nó xin, bị thu hồi ngay
              (KRL của Host CA).
            </li>
            {features?.node_client_provisioning && s.node_client && (
              <li>
                Nếu client Keycloak <code>{s.node_client}</code> do SSHTrust tạo, nó cũng sẽ bị xóa theo (node trên server này mất quyền gọi CA).
              </li>
            )}
            <li>Không hoàn tác được; tên server có thể bị tạo lại nhưng quyền cũ không khôi phục.</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
