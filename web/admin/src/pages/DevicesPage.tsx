import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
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
  const { t } = useTranslation();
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
      <PageHeader title={t('pages.devices.title')} />
      <FilterCard
        onSubmit={(e) => {
          e.preventDefault();
          update({ owner: ownerDraft.trim() });
        }}
      >
        <Field label={t('portal.status')} className="col-md-3">
          <select className="form-select" value={status} onChange={(e) => update({ status: e.target.value })}>
            <option value="">{t('pages.devices.all')}</option>
            <option value="pending">{t('status.pending')}</option>
            <option value="active">{t('status.active')}</option>
            <option value="revoked">{t('status.revoked')}</option>
          </select>
        </Field>
        <Field label={t('pages.devices.owner')} className="col-md-7">
          <input className="form-control" value={ownerDraft} onChange={(e) => setOwnerDraft(e.target.value)} spellCheck={false} />
        </Field>
        <div className="col-md-2">
          <button className="btn btn-primary w-100">{t('portal.filter')}</button>
        </div>
      </FilterCard>
      <ErrorBox message={devices.error} onRetry={devices.reload} />
      {devices.loading && !devices.data && <Loading />}
      {devices.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>{t('portal.device')}</th>
                <th>{t('pages.devices.owner')}</th>
                <th>Platform</th>
                <th>Key</th>
                <th>{t('portal.status')}</th>
                <th>Created / last seen</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {devices.data.map((d) => (
                <tr key={d.id}>
                  <td>
                    {d.name}
                    <div className="text-secondary small">
                      <Link to={`/audit?device_id=${encodeURIComponent(d.id)}&range=all`} title={t('pages.devices.deviceLog')}>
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
          {devices.data.length === 0 && <Empty>{t('pages.devices.noMatch')}</Empty>}
        </TableWrap>
      )}
    </>
  );
}

/** Đoạn mở đầu hộp "Duyệt thiết bị". Tên thiết bị do thiết bị tự khai: chỉ đi qua `text` (SafeTrans). */
export function ApproveDeviceIntro({ label }: { label: string }) {
  return (
    <p>
      <SafeTrans i18nKey="devicesPageDialogs.approveIntro" text={{ label }} components={{ strong: <strong /> }} />
    </p>
  );
}

/** Đoạn mở đầu hộp "Thu hồi thiết bị". */
export function RevokeDeviceIntro({ label, id }: { label: string; id: string }) {
  return (
    <p>
      <SafeTrans i18nKey="devicesPageDialogs.revokeIntro" text={{ label, id }} components={{ strong: <strong />, code: <code /> }} />
    </p>
  );
}

export function DeviceActions({ device, onChanged }: { device: Device; onChanged: () => void }) {
  const { t } = useTranslation();
  const { api, username } = useAuth();
  const { features } = useFeatures();
  const [mode, setMode] = useState<'approve' | 'revoke' | 'attest' | 'unattest' | 'delete' | null>(null);
  const { showAttest, attestDisabledReason: selfReason, showUnattest } = attestActions(device, features, username);
  const deleteReason = selfDeleteReason(device, username);
  const label = `${device.name} (${device.owner_username ?? t('pages.devices.unknownOwner')}, ${device.platform})`;
  return (
    <>
      <div className="btn-list">
        {device.status === 'pending' && (
          <button className="btn btn-sm btn-primary" onClick={() => setMode('approve')}>
            {t('pages.devices.approve')}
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
              {keyAssurance(device) === 'admin' ? t('pages.devices.reattest') : t('pages.devices.attest')}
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
            {t('portal.remove')}
          </button>
        )}
        {device.status !== 'revoked' && (
          <button className="btn btn-sm btn-outline-danger" onClick={() => setMode('revoke')}>
            {t('pages.devices.revoke')}
          </button>
        )}
        <span title={deleteReason ?? undefined}>
          <button
            className="btn btn-sm btn-danger"
            disabled={deleteReason !== null}
            aria-describedby={deleteReason ? `self-delete-${device.id}` : undefined}
            onClick={() => setMode('delete')}
          >
            {t('pages.devices.delete')}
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
          title={t('pages.devices.approveTitle')}
          confirmLabel={t('pages.devices.approve')}
          reauth="device-approve"
          run={async () => {
            await api.approveDevice(device.id);
            return <>{t('pages.devices.approve')} {device.name}.</>;
          }}
          onClose={(done) => {
            setMode(null);
            if (done) onChanged();
          }}
        >
          <ApproveDeviceIntro label={label} />
          <DevicePendingGrants deviceId={device.id} />
          {device.key_protection === 'software' && (
            <Alert kind="warn">{t('devicesPage.softwareKeyProd')}</Alert>
          )}
          {keyAssurance(device) === 'declared' && (
            <p className="text-secondary small">{t('devicesPage.declaredUnconfirmed')}</p>
          )}
        </ConfirmDialog>
      )}
      {mode === 'revoke' && (
        <ConfirmDialog
          title={t('pages.devices.revokeTitle')}
          danger
          confirmLabel={t('pages.devices.revoke')}
          run={async () => {
            await api.revokeDevice(device.id);
            return <>{t('pages.devices.revoke')} {device.name}; active certificates were added to the KRL.</>;
          }}
          onClose={(done) => {
            setMode(null);
            if (done) onChanged();
          }}
        >
          <RevokeDeviceIntro label={label} id={device.id} />
          <ul>
            <li>{t('devicesPageDialogs.revokeRuleCerts')}</li>
            <li>{t('devicesPageDialogs.revokeRuleNew')}</li>
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
