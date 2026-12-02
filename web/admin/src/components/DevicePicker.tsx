import { useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { Device } from '../api/types';
import { DEVICE_PICKER_LIMIT, asDeviceId, filterDevices, isGrantableDevice } from '../lib/devicePicker';
import { deviceStatusNote } from '../lib/grantSubject';
import { shorten } from '../lib/format';
import { Alert, StatusBadge } from './ui';

interface Props {
  label: string;
  /** Danh sách thiết bị đã tải từ GET /v1/admin/devices (undefined khi đang tải hoặc lỗi). */
  devices: Device[] | undefined;
  loading: boolean;
  loadError?: string;
  /** ID thiết bị đã chọn ('' = chưa chọn). */
  value: string;
  onChange: (id: string) => void;
  error?: string;
}

/**
 * Chọn thiết bị để cấp quyền: tìm theo chủ/tên/ID trong danh sách thiết bị, hoặc dán ID 32 hex. Thiết bị đã thu hồi
 * hiện nhưng không chọn được; thiết bị chờ duyệt chọn được kèm cảnh báo. Không gọi thư mục Keycloak.
 */
export function DevicePicker({ label, devices, loading, loadError, value, onChange, error }: Props) {
  const { t } = useTranslation();
  const uid = useId();
  const [q, setQ] = useState('');
  const matches = useMemo(() => (devices ? filterDevices(devices, q) : []), [devices, q]);
  const shown = matches.slice(0, DEVICE_PICKER_LIMIT);
  const typedId = asDeviceId(q);
  const typedKnown = typedId !== null && !!devices?.some((d) => d.id === typedId);
  const selected = value ? devices?.find((d) => d.id === value) : undefined;

  if (value) {
    const note = selected ? deviceStatusNote(selected.status) : undefined;
    return (
      <div>
        <span className="form-label">{label}</span>
        <div className="d-flex align-items-center gap-2 flex-wrap">
          <span className="badge bg-secondary-lt fs-5" title={value}>
            {selected ? (
              <>
                {selected.name}
                {selected.owner_username && <span className="text-secondary"> ({t('components.owner', { name: selected.owner_username })})</span>}
              </>
            ) : (
              <code>{shorten(value, 12)}</code>
            )}
          </span>
          {selected && <StatusBadge status={selected.status} />}
          <button type="button" className="btn btn-sm" onClick={() => onChange('')}>
            {t('components.change')}
          </button>
        </div>
        <div className="text-secondary small mt-1">
          ID: <code>{value}</code>
        </div>
        {selected?.status === 'pending' && (
          <Alert kind="warn">
            <strong>{t('components.pendingDevice')}</strong> {note} {t('components.pendingDeviceNote')}
          </Alert>
        )}
        {!selected && devices && (
          <Alert kind="warn">{t('components.unknownDevice')}</Alert>
        )}
        {error && <div className="text-danger small">{error}</div>}
      </div>
    );
  }

  return (
    <div>
      <label className="d-block" htmlFor={`${uid}-q`}>
        <span className="form-label">{label}</span>
      </label>
      <input
        id={`${uid}-q`}
        type="search"
        className={error ? 'form-control is-invalid' : 'form-control'}
        value={q}
        onChange={(e) => setQ(e.target.value)}
        placeholder={t('components.chooseDevice')}
        spellCheck={false}
        autoComplete="off"
      />
      {error && <div className="invalid-feedback d-block">{error}</div>}
      {loading && <div className="text-secondary small mt-1">{t('components.loadingDevices')}</div>}
      {loadError && <div className="text-danger small mt-1">{t('components.loadDevicesError', { error: loadError })}</div>}
      {typedId && !typedKnown && (
        <button type="button" className="btn btn-sm mt-2" onClick={() => onChange(typedId)}>
          {t('components.useId')} <code>{typedId}</code>
        </button>
      )}
      {devices && (
        <div className="list-group mt-2" style={{ maxHeight: '14rem', overflowY: 'auto' }} aria-label={t('components.deviceList')}>
          {shown.map((d) => {
            const ok = isGrantableDevice(d);
            return (
              <button
                key={d.id}
                type="button"
                className="list-group-item list-group-item-action d-flex justify-content-between align-items-center"
                disabled={!ok}
                title={ok ? d.id : t('components.revokedDevice')}
                onClick={() => onChange(d.id)}
              >
                <span>
                  {d.name}{' '}
                  <span className="text-secondary small">
                    {d.owner_username ? `${t('components.owner', { name: d.owner_username })} · ` : ''}
                    <code>{shorten(d.id, 8)}</code>
                  </span>
                </span>
                <StatusBadge status={d.status} />
              </button>
            );
          })}
          {shown.length === 0 && <div className="list-group-item text-secondary">{t('components.noMatchingDevices')}</div>}
        </div>
      )}
      {matches.length > shown.length && (
        <div className="text-secondary small mt-1">{t('components.moreDevices', { count: matches.length - shown.length })}</div>
      )}
    </div>
  );
}
