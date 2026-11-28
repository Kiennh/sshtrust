import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import type { Device, DeviceStatus } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { useFeatures } from '../auth/useFeatures';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { AttestDeviceDialog, UnattestDeviceDialog } from '../components/DeviceAttestation';
import { DeleteDeviceDialog } from '../components/DeviceDeleteDialog';
import { DeviceKeyCell } from '../components/DeviceKeyCell';
import { DevicePendingGrants } from '../components/DevicePendingGrants';
import { Alert, Empty, ErrorBox, Field, FilterCard, Loading, PageHeader, StatusBadge, TABLE_CLASS, TableWrap } from '../components/ui';
import { attestActions, keyAssurance } from '../lib/deviceAttest';
import { selfDeleteReason } from '../lib/deviceDelete';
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
  const { features } = useFeatures();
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
      <PageHeader title="Thiết bị" />
      <FilterCard
        onSubmit={(e) => {
          e.preventDefault();
          update({ owner: ownerDraft.trim() });
        }}
      >
        <Field label="Trạng thái" className="col-md-3">
          <select className="form-select" value={status} onChange={(e) => update({ status: e.target.value })}>
            <option value="">Tất cả</option>
            <option value="pending">Chờ duyệt</option>
            <option value="active">Hoạt động</option>
            <option value="revoked">Đã thu hồi</option>
          </select>
        </Field>
        <Field label="Chủ sở hữu (username hoặc sub, khớp chính xác)" className="col-md-7">
          <input className="form-control" value={ownerDraft} onChange={(e) => setOwnerDraft(e.target.value)} spellCheck={false} />
        </Field>
        <div className="col-md-2">
          <button className="btn btn-primary w-100">Lọc</button>
        </div>
      </FilterCard>
      <ErrorBox message={devices.error} onRetry={devices.reload} />
      {devices.loading && !devices.data && <Loading />}
      {devices.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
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
                    <div className="text-secondary small">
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
                    <DeviceKeyCell device={d} adminAttestationEnabled={features?.admin_attestation} />
                  </td>
                  <td>
                    <StatusBadge status={d.status} />
                  </td>
                  <td>
                    {fmtTime(d.created_at)}
                    <div className="text-secondary small">{fmtTime(d.last_seen_at)}</div>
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
  const { api, username } = useAuth();
  const { features } = useFeatures();
  const [mode, setMode] = useState<'approve' | 'revoke' | 'attest' | 'unattest' | 'delete' | null>(null);
  const { showAttest, attestDisabledReason: selfReason, showUnattest } = attestActions(device, features, username);
  const deleteReason = selfDeleteReason(device, username);
  const label = `${device.name} (${device.owner_username ?? 'không rõ chủ'}, ${device.platform})`;
  return (
    <>
      <div className="btn-list">
        {device.status === 'pending' && (
          <button className="btn btn-sm btn-primary" onClick={() => setMode('approve')}>
            Duyệt
          </button>
        )}
        {showAttest && (
          <span title={selfReason ?? undefined}>
            <button
              className="btn btn-sm btn-outline-warning"
              disabled={selfReason !== null}
              aria-describedby={selfReason ? `self-attest-${device.id}` : undefined}
              onClick={() => setMode('attest')}
            >
              {keyAssurance(device) === 'admin' ? 'Xác nhận lại phần cứng' : 'Xác nhận phần cứng'}
            </button>
            {selfReason && (
              <span id={`self-attest-${device.id}`} className="d-block text-secondary small" style={{ maxWidth: '16rem' }}>
                {selfReason}
              </span>
            )}
          </span>
        )}
        {showUnattest && (
          <button className="btn btn-sm btn-outline-secondary" onClick={() => setMode('unattest')}>
            Gỡ xác nhận
          </button>
        )}
        {device.status !== 'revoked' && (
          <button className="btn btn-sm btn-outline-danger" onClick={() => setMode('revoke')}>
            Thu hồi
          </button>
        )}
        <span title={deleteReason ?? undefined}>
          <button
            className="btn btn-sm btn-danger"
            disabled={deleteReason !== null}
            aria-describedby={deleteReason ? `self-delete-${device.id}` : undefined}
            onClick={() => setMode('delete')}
          >
            Xoá hẳn
          </button>
          {deleteReason && (
            <span id={`self-delete-${device.id}`} className="d-block text-secondary small" style={{ maxWidth: '16rem' }}>
              {deleteReason}
            </span>
          )}
        </span>
      </div>
      {mode === 'delete' && (
        <DeleteDeviceDialog
          device={device}
          onClose={(done) => {
            setMode(null);
            if (done) onChanged();
          }}
        />
      )}
      {mode === 'attest' && (
        <AttestDeviceDialog
          device={device}
          onClose={(done) => {
            setMode(null);
            if (done) onChanged();
          }}
        />
      )}
      {mode === 'unattest' && (
        <UnattestDeviceDialog
          device={device}
          onClose={(done) => {
            setMode(null);
            if (done) onChanged();
          }}
        />
      )}
      {mode === 'approve' && (
        <ConfirmDialog
          title="Duyệt thiết bị"
          confirmLabel="Duyệt"
          reauth="device-approve"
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
          <DevicePendingGrants deviceId={device.id} />
          {device.key_protection === 'software' && (
            <Alert kind="warn">Thiết bị dùng khóa phần mềm: không được cấp cert vào server prod.</Alert>
          )}
          {keyAssurance(device) === 'declared' && (
            <p className="text-secondary small">Thiết bị khai báo phần cứng nhưng chưa được xác nhận: CA xử lý như khóa phần mềm.</p>
          )}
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
