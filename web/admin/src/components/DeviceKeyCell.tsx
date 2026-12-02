import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import type { Device } from '../api/types';
import { adminAttestationInEffect, keyAssurance } from '../lib/deviceAttest';
import { fmtTime, shorten } from '../lib/format';
import { Badge, Icon } from './ui';

/**
 * Ô "Khóa" của thiết bị: ba/bốn trạng thái phải phân biệt được ngay (khóa phần mềm; khai phần cứng chưa xác nhận; đã
 * xác minh bằng attestation thật; quản trị viên xác nhận thủ công). Xác nhận thủ công KHÔNG dùng màu xanh hay biểu
 * tượng "đã xác minh": đó là tin vào quản trị viên, không phải bằng chứng phần cứng.
 * `adminAttestationEnabled`: features.admin_attestation (undefined = chưa biết); false => CA bỏ qua xác nhận thủ công.
 */
export function DeviceKeyCell({ device, adminAttestationEnabled }: { device: Device; adminAttestationEnabled?: boolean }) {
  const { t } = useTranslation();
  const a = keyAssurance(device);
  return (
    <div data-assurance={a}>
      <span>{device.key_protection}</span>{' '}
      {a === 'software' && <Badge kind="warn">{t('deviceKeyCell.software')}</Badge>}
      {a === 'declared' && (
        <>
          <Badge title={t('deviceKeyCell.declaredTitle')}>{t('deviceKeyCell.declaredBadge')}</Badge>
          <div className="text-secondary small">{t('deviceKeyCell.declaredNote')}</div>
        </>
      )}
      {a === 'platform' && (
        <Badge kind="ok" title={t('deviceKeyCell.platformTitle')}>
          <Icon name="shield-check" /> {t('deviceKeyCell.platformBadge')}
        </Badge>
      )}
      {a === 'admin' && (
        <>
          <Badge kind="attest-admin" title={t('deviceKeyCell.adminTitle')}>
            {t('deviceKeyCell.adminBadge')}
          </Badge>
          <div className="text-secondary small text-break">
            {device.attested_by && (
              <SafeTrans
                i18nKey="deviceKeyCell.attestedBy"
                text={{ by: shorten(device.attested_by, 13) }}
                components={{ code: <code title={device.attested_by} /> }}
              />
            )}
            {device.attested_at && <> {t('deviceKeyCell.attestedAt', { at: fmtTime(device.attested_at) })}</>}
          </div>
          {device.attestation_note && <div className="small text-break">{t('deviceKeyCell.note', { note: device.attestation_note })}</div>}
          <div className="text-secondary small">{t('deviceKeyCell.trust')}</div>
          {!adminAttestationInEffect(device, adminAttestationEnabled) && <div className="text-danger small">{t('deviceKeyCell.disabledWarn')}</div>}
        </>
      )}
      {device.device_fingerprint && (
        <div className="text-secondary small text-break">
          <SafeTrans i18nKey="deviceKeyCell.fingerprint" text={{ fp: device.device_fingerprint }} components={{ code: <code /> }} />
        </div>
      )}
      {device.serial && (
        <div className="text-secondary small text-break">
          <SafeTrans i18nKey="deviceKeyCell.serial" text={{ serial: device.serial }} components={{ code: <code /> }} />
        </div>
      )}
    </div>
  );
}
