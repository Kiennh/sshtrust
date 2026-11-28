import { useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Alert, Badge, Crumbs, Empty, EnvBadge, ErrorBox, Field, FilterCard, Loading, PageHeader, StatusBadge, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime, shorten } from '../lib/format';
import { viaLabel } from '../lib/grantSubject';
import { useAsync } from '../lib/useAsync';
import type { Device } from '../api/types';
import { DeviceKeyCell } from '../components/DeviceKeyCell';
import { useFeatures } from '../auth/useFeatures';
import { DeviceActions } from './DevicesPage';

export function UsersPage() {
  const { api } = useAuth();
  const users = useAsync(() => api.listUsers(), [api]);
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const n = q.trim().toLowerCase();
    return (users.data ?? []).filter((u) => !n || u.username.toLowerCase().includes(n) || u.sub.toLowerCase().includes(n));
  }, [users.data, q]);
  return (
    <>
      <PageHeader title="Người dùng" />
      <Alert>
        Danh sách suy ra từ các thiết bị đã đăng ký. Người dùng chưa từng đăng ký thiết bị sẽ không xuất hiện ở đây, nhưng vẫn
        mở được trang chi tiết bằng cách nhập trực tiếp username trên URL.
      </Alert>
      <FilterCard>
        <Field label="Tìm kiếm" className="col-12">
          <input type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder="username hoặc sub" />
        </Field>
      </FilterCard>
      <ErrorBox message={users.error} onRetry={users.reload} />
      {users.loading && !users.data && <Loading />}
      {users.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>Username</th>
                <th>Sub</th>
                <th>Thiết bị (hoạt động / tổng)</th>
                <th>Lần cuối thấy</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((u) => (
                <tr key={u.sub}>
                  <td>
                    <Link to={`/users/${encodeURIComponent(u.username)}`}>{u.username}</Link>
                  </td>
                  <td title={u.sub}>
                    <code>{shorten(u.sub, 10)}</code>
                  </td>
                  <td>
                    {u.active_devices} / {u.devices}
                  </td>
                  <td>{fmtTime(u.last_seen_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <Empty>Không có người dùng.</Empty>}
        </TableWrap>
      )}
    </>
  );
}

export function UserDetailPage() {
  const { username = '' } = useParams();
  const { api } = useAuth();
  const access = useAsync(() => api.userAccess(username), [api, username]);
  const devices = useAsync(() => api.listDevices({ owner: username }), [api, username]);
  const [revoking, setRevoking] = useState(false);

  const a = access.data;
  const reloadAll = () => {
    access.reload();
    devices.reload();
  };

  return (
    <>
      <PageHeader
        pretitle={<Crumbs parent={{ to: '/users', label: 'Người dùng' }} current={username} />}
        title={username}
        actions={
          <>
            <Link className="btn" to={`/audit?user=${encodeURIComponent(username)}`}>
              Log truy cập
            </Link>
            <Link className="btn" to={`/certs?user=${encodeURIComponent(username)}`}>
              Mọi chứng chỉ
            </Link>
            <button className="btn btn-outline-danger" disabled={!a || a.subs.length === 0} onClick={() => setRevoking(true)}>
              Thu hồi người dùng
            </button>
          </>
        }
      />
      <Alert>
        Chỉ hiện quyền cấp <strong>trực tiếp</strong> cho username và quyền cấp riêng cho các <strong>thiết bị</strong> của người
        dùng (nguồn "thiết bị": chỉ có hiệu lực trên đúng thiết bị đó). Quyền cấp theo nhóm Keycloak không hiện ở bảng quyền vì CA
        không biết thành viên nhóm trước khi người dùng trình token; xem các cert còn hạn bên dưới để biết quyền thực tế đang
        dùng (kể cả từ nhóm).
      </Alert>
      <ErrorBox message={access.error} onRetry={access.reload} />
      {access.loading && !a && <Loading />}
      {a && (
        <>
          <p className="text-secondary small">
            Sub: {a.subs.length ? a.subs.map((s) => <code key={s}>{s} </code>) : 'chưa biết (người dùng chưa đăng ký thiết bị)'}
          </p>
          <h2 className="h3 mt-4 mb-3">Quyền trực tiếp</h2>
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>Server</th>
                  <th>Account</th>
                  <th>Principal</th>
                  <th>Nguồn</th>
                  <th>Hạn</th>
                  <th>Ghi chú</th>
                </tr>
              </thead>
              <tbody>
                {a.grants.map((g) => (
                  <tr key={g.grant_id} className={g.expired ? 'dim' : undefined}>
                    <td>
                      <Link to={`/servers/${g.server_id}`}>{g.server}</Link> <EnvBadge env={g.env} />
                      <div className="text-secondary small">
                        {g.hostname}:{g.port}
                      </div>
                    </td>
                    <td>
                      <code>{g.account}</code>
                    </td>
                    <td>
                      <code>{g.principal}</code>
                    </td>
                    <td>
                      {viaLabel(g.via)}
                      {g.via === 'device' && g.device_id && (
                        <div className="text-secondary small">
                          <Link to={`/grants?view=subject&type=device&subject=${encodeURIComponent(g.device_id)}`} title={g.device_id}>
                            <code>{shorten(g.device_id, 10)}</code>
                          </Link>
                          {' · chỉ thiết bị này'}
                        </div>
                      )}
                    </td>
                    <td>
                      {g.expires_at ? fmtTime(g.expires_at) : 'không hết hạn'} {g.expired && <Badge kind="bad">hết hạn</Badge>}
                    </td>
                    <td>
                      {g.sensitive && <Badge kind="warn">nhạy cảm (MFA)</Badge>}
                      {g.hardware_key_required && <Badge kind="warn">cần khóa phần cứng</Badge>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {a.grants.length === 0 && <Empty>Không có quyền cấp trực tiếp.</Empty>}
          </TableWrap>
          <p>
            <Link to={`/grants?view=subject&type=user&subject=${encodeURIComponent(username)}`}>Quản lý quyền của người dùng này</Link>
          </p>

          <h2 className="h3 mt-4 mb-3">Chứng chỉ còn hạn</h2>
          <TableWrap>
            <table className={TABLE_CLASS}>
              <thead>
                <tr>
                  <th>Serial</th>
                  <th>Principals</th>
                  <th>Thiết bị</th>
                  <th>Hiệu lực</th>
                  <th>Trạng thái</th>
                </tr>
              </thead>
              <tbody>
                {a.live_certs.map((c) => (
                  <tr key={c.serial}>
                    <td>
                      <Link to={`/audit?serial=${encodeURIComponent(c.serial)}&range=all`}>{c.serial}</Link>
                    </td>
                    <td>{c.principals.map((p) => <Badge key={p}>{p}</Badge>)}</td>
                    <td>
                      <code>{shorten(c.device_id, 10)}</code>
                    </td>
                    <td>
                      {fmtTime(c.valid_after)} - {fmtTime(c.valid_until)}
                    </td>
                    <td>{c.revoked ? <Badge kind="bad">đã thu hồi</Badge> : <Badge kind="ok">hiệu lực</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {a.live_certs.length === 0 && <Empty>Không có cert còn hạn.</Empty>}
          </TableWrap>
        </>
      )}

      <h2 className="h3 mt-4 mb-3">Thiết bị</h2>
      <ErrorBox message={devices.error} onRetry={devices.reload} />
      {devices.data && <DeviceTable devices={devices.data} onChanged={reloadAll} />}

      {revoking && a && (
        <ConfirmDialog
          title={`Thu hồi người dùng ${username}`}
          danger
          confirmText={username}
          confirmLabel="Thu hồi người dùng"
          run={async () => {
            for (const sub of a.subs) await api.revokeUser(sub);
            return <>Đã thu hồi mọi thiết bị và chứng chỉ của {username}.</>;
          }}
          onClose={(done) => {
            setRevoking(false);
            if (done) reloadAll();
          }}
        >
          <p>
            Thu hồi <strong>toàn bộ thiết bị và chứng chỉ</strong> của <strong>{username}</strong> (sub: {a.subs.join(', ')}).
          </p>
          <ul>
            <li>Mọi thiết bị của người dùng chuyển sang "đã thu hồi"; cert còn hạn bị đưa vào KRL.</li>
            <li>Phiên SSH mới bằng cert cũ bị chặn; người dùng phải đăng ký lại thiết bị.</li>
            <li>Không xóa quyền (grant) của người dùng.</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}

function DeviceTable({ devices, onChanged }: { devices: Device[]; onChanged: () => void }) {
  const { features } = useFeatures();
  return (
    <TableWrap>
      <table className={TABLE_CLASS}>
        <thead>
          <tr>
            <th>Tên</th>
            <th>Nền tảng</th>
            <th>Khóa</th>
            <th>Trạng thái</th>
            <th>Lần cuối thấy</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <td>
                {d.name}
                <div className="text-secondary small">
                  <Link to={`/audit?device_id=${encodeURIComponent(d.id)}&range=all`}>
                    <code>{shorten(d.id, 10)}</code>
                  </Link>
                </div>
              </td>
              <td>{d.platform}</td>
              <td>
                <DeviceKeyCell device={d} adminAttestationEnabled={features?.admin_attestation} />
              </td>
              <td>
                <StatusBadge status={d.status} />
              </td>
              <td>{fmtTime(d.last_seen_at)}</td>
              <td>
                <DeviceActions device={d} onChanged={onChanged} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {devices.length === 0 && <Empty>Chưa có thiết bị.</Empty>}
    </TableWrap>
  );
}
