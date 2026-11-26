import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import type { Device, DeviceStatus } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Badge, Empty, ErrorBox, Loading, StatusBadge, TableWrap } from '../components/ui';
import { fmtTime, shorten } from '../lib/format';
import { useAsync } from '../lib/useAsync';

const STATUSES: DeviceStatus[] = ['pending', 'active', 'revoked'];

export function DevicesPage() {
  const { api } = useAuth();
  const [sp, setSp] = useSearchParams();
  const statusParam = sp.get('status');
  const status = (STATUSES as string[]).includes(statusParam ?? '') ? (statusParam as DeviceStatus) : '';
  const owner = sp.get('owner') ?? '';
  const [ownerDraft, setOwnerDraft] = useState(owner);
  const devices = useAsync(() => api.listDevices({ status, owner: owner || undefined }), [api, status, owner]);

  const update = (next: { status?: string; owner?: string }) => {
    const p = new URLSearchParams();
    const st = next.status ?? status;
    const ow = next.owner ?? owner;
    if (st) p.set('status', st);
    if (ow) p.set('owner', ow);
    setSp(p, { replace: true });
  };

  return (
    <>
      <div className="page-head">
        <h1>Thiết bị</h1>
      </div>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          update({ owner: ownerDraft.trim() });
        }}
      >
        <label className="field">
          <span>Trạng thái</span>
          <select value={status} onChange={(e) => update({ status: e.target.value })}>
            <option value="">Tất cả</option>
            <option value="pending">Chờ duyệt</option>
            <option value="active">Hoạt động</option>
            <option value="revoked">Đã thu hồi</option>
          </select>
        </label>
        <label className="field grow">
          <span>Chủ sở hữu (username hoặc sub, khớp chính xác)</span>
          <input value={ownerDraft} onChange={(e) => setOwnerDraft(e.target.value)} spellCheck={false} />
        </label>
        <button className="btn">Lọc</button>
      </form>
      <ErrorBox message={devices.error} onRetry={devices.reload} />
      {devices.loading && !devices.data && <Loading />}
      {devices.data && (
        <TableWrap>
          <table>
            <thead>
              <tr>
                <th>Thiết bị</th>
                <th>Chủ sở hữu</th>
                <th>Nền tảng</th>
                <th>Khóa</th>
                <th>Trạng thái</th>
                <th>Tạo / lần cuối thấy</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {devices.data.map((d) => (
                <tr key={d.id}>
                  <td>
                    {d.name}
                    <div className="muted small">
                      <Link to={`/audit?device_id=${encodeURIComponent(d.id)}&range=all`} title="Xem log của thiết bị">
                        <code>{shorten(d.id, 10)}</code>
                      </Link>
                    </div>
                  </td>
                  <td>
                    {d.owner_username ? <Link to={`/users/${encodeURIComponent(d.owner_username)}`}>{d.owner_username}</Link> : '-'}
                  </td>
                  <td>{d.platform}</td>
                  <td>
                    {d.key_protection} {d.attested && <Badge kind="ok">attested</Badge>}
                    {d.key_protection === 'software' && <Badge kind="warn">khóa phần mềm</Badge>}
                  </td>
                  <td>
                    <StatusBadge status={d.status} />
                  </td>
                  <td>
                    {fmtTime(d.created_at)}
                    <div className="muted small">{fmtTime(d.last_seen_at)}</div>
                  </td>
                  <td>
                    <DeviceActions device={d} onChanged={devices.reload} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {devices.data.length === 0 && <Empty>Không có thiết bị khớp bộ lọc.</Empty>}
        </TableWrap>
      )}
    </>
  );
}

export function DeviceActions({ device, onChanged }: { device: Device; onChanged: () => void }) {
  const { api } = useAuth();
  const [mode, setMode] = useState<'approve' | 'revoke' | null>(null);
  const label = `${device.name} (${device.owner_username ?? 'không rõ chủ'}, ${device.platform})`;
  return (
    <>
      <div className="actions">
        {device.status === 'pending' && (
          <button className="btn btn-small btn-primary" onClick={() => setMode('approve')}>
            Duyệt
          </button>
        )}
        {device.status !== 'revoked' && (
          <button className="btn btn-small btn-danger" onClick={() => setMode('revoke')}>
            Thu hồi
          </button>
        )}
      </div>
      {mode === 'approve' && (
        <ConfirmDialog
          title="Duyệt thiết bị"
          confirmLabel="Duyệt"
          run={async () => {
            await api.approveDevice(device.id);
            return <>Đã duyệt thiết bị {device.name}.</>;
          }}
          onClose={(done) => {
            setMode(null);
            if (done) onChanged();
          }}
        >
          <p>
            Duyệt thiết bị <strong>{label}</strong>. Sau khi duyệt, thiết bị này có thể xin chứng chỉ SSH theo quyền của chủ sở
            hữu.
          </p>
          {device.key_protection === 'software' && (
            <p className="alert alert-warn">Thiết bị dùng khóa phần mềm: không được cấp cert vào server prod.</p>
          )}
          {!device.attested && <p className="muted small">Thiết bị chưa có attestation.</p>}
        </ConfirmDialog>
      )}
      {mode === 'revoke' && (
        <ConfirmDialog
          title="Thu hồi thiết bị"
          danger
          confirmLabel="Thu hồi thiết bị"
          run={async () => {
            await api.revokeDevice(device.id);
            return <>Đã thu hồi thiết bị {device.name}; cert còn hạn của thiết bị đã được đưa vào KRL.</>;
          }}
          onClose={(done) => {
            setMode(null);
            if (done) onChanged();
          }}
        >
          <p>
            Thu hồi thiết bị <strong>{label}</strong> (ID <code>{device.id}</code>).
          </p>
          <ul>
            <li>Mọi cert còn hạn do thiết bị này xin bị đưa vào KRL và hết hiệu lực trên các node.</li>
            <li>Thiết bị không xin được cert mới; muốn dùng lại.</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
