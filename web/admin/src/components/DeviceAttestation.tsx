import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import type { Device } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { describeAttestError, keyAssurance, NOTE_MAX, NOTE_MIN, submitAttest, validateAttestNote } from '../lib/deviceAttest';
import { fmtTime } from '../lib/format';
import { tKey } from '../i18n';
import { ConfirmDialog } from './ConfirmDialog';
import { CopyBlock } from './CopyBlock';
import { Alert, Check, ctl, Field } from './ui';

function deviceLabel(d: Device): string {
  return `${d.name} (${d.owner_username ?? tKey('attestDialog.unknownOwner')}, ${d.platform})`;
}

/** Hộp thoại xác nhận phần cứng thủ công. Thao tác nguy hiểm: kiểm đăng nhập gần đây/token nâng quyền như duyệt thiết bị. */
export function AttestDeviceDialog({ device, onClose }: { device: Device; onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [rawNote, setRawNote] = useState('');
  const [ack, setAck] = useState(false);
  const check = validateAttestNote(rawNote);
  const shownError = rawNote.length > 0 ? check.error ?? undefined : undefined;
  const replacing = keyAssurance(device) === 'admin';
  const len = [...check.note].length;
  const replacedKey = device.attested_by
    ? device.attested_at
      ? 'attestDialog.replacedByAt'
      : 'attestDialog.replacedBy'
    : device.attested_at
      ? 'attestDialog.replacedAt'
      : 'attestDialog.replacedNone';

  return (
    <ConfirmDialog
      title={t('attestDialog.title')}
      confirmLabel={t('attestDialog.confirmLabel')}
      reauth="device-attest"
      confirmDisabled={check.error !== null || !ack}
      describeError={describeAttestError}
      run={async () => {
        await submitAttest(api, device.id, rawNote);
        return <SafeTrans i18nKey="attestDialog.done" text={{ name: device.name }} components={{ code: <code /> }} />;
      }}
      onClose={onClose}
    >
      <Alert kind="warn" strong>
        <SafeTrans i18nKey="attestDialog.warnStrong" components={{ strong: <strong />, code: <code /> }} />
      </Alert>
      {replacing && (
        <Alert kind="warn">
          <SafeTrans
            i18nKey={replacedKey}
            text={{ by: device.attested_by ?? '', at: device.attested_at ? fmtTime(device.attested_at) : '' }}
            components={{ code: <code /> }}
          />
        </Alert>
      )}
      <dl className="row mb-3">
        <dt className="col-sm-4">{t('attestDialog.rowDevice')}</dt>
        <dd className="col-sm-8">{deviceLabel(device)}</dd>
        <dt className="col-sm-4">{t('attestDialog.rowOwner')}</dt>
        <dd className="col-sm-8">{device.owner_username ?? t('attestDialog.ownerUnknown')}</dd>
        <dt className="col-sm-4">{t('attestDialog.rowKeyType')}</dt>
        <dd className="col-sm-8">
          <code>{device.key_protection}</code>
        </dd>
        <dt className="col-sm-4">{t('attestDialog.rowId')}</dt>
        <dd className="col-sm-8">
          <code className="text-break">{device.id}</code>
        </dd>
        <dt className="col-sm-4">Serial</dt>
        <dd className="col-sm-8">
          {device.serial ? (
            <>
              <code className="text-break">{device.serial}</code>
              <div className="text-secondary small">{t('attestDialog.serialNote')}</div>
            </>
          ) : (
            <span className="text-secondary">{t('attestDialog.noSerial')}</span>
          )}
        </dd>
      </dl>
      {device.device_fingerprint ? (
        <CopyBlock label={t('attestDialog.fingerprintLabel')} text={device.device_fingerprint} />
      ) : (
        <Alert kind="warn">{t('attestDialog.noFingerprint')}</Alert>
      )}
      <Field
        label={t('attestDialog.noteLabel', { min: NOTE_MIN, max: NOTE_MAX })}
        error={shownError}
      >
        <input
          className={ctl(shownError)}
          value={rawNote}
          onChange={(e) => setRawNote(e.target.value)}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={shownError ? true : undefined}
          placeholder={t('attestDialog.notePlaceholder')}
        />
        <div className="form-hint">{t('attestDialog.noteHint', { len, max: NOTE_MAX })}</div>
      </Field>
      <Check checked={ack} onChange={setAck}>
        {t('attestDialog.ack')}
      </Check>
    </ConfirmDialog>
  );
}

/** Hộp thoại gỡ xác nhận thủ công: thu hồi mọi chứng chỉ còn hạn của thiết bị. Không cần đăng nhập lại. */
export function UnattestDeviceDialog({ device, onClose }: { device: Device; onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  return (
    <ConfirmDialog
      title={t('unattestDialog.title')}
      danger
      confirmLabel={t('unattestDialog.confirmLabel')}
      describeError={describeAttestError}
      run={async () => {
        await api.unattestDevice(device.id);
        return <SafeTrans i18nKey="unattestDialog.done" text={{ name: device.name }} />;
      }}
      onClose={onClose}
    >
      <p>
        <SafeTrans
          i18nKey="unattestDialog.intro"
          text={{ label: deviceLabel(device), id: device.id }}
          components={{ strong: <strong />, code: <code /> }}
        />
      </p>
      <ul>
        <li>
          <SafeTrans i18nKey="unattestDialog.ruleRevoked" components={{ strong: <strong /> }} />
        </li>
        <li>{t('unattestDialog.ruleSoftware')}</li>
      </ul>
    </ConfirmDialog>
  );
}
