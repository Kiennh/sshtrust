import { useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import type { Device } from '../api/types';
import { describeDeleteError, deleteConfirmText } from '../lib/deviceDelete';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog } from './ConfirmDialog';

/** Hộp thoại "Xoá hẳn thiết bị": thao tác nguy hiểm (đăng nhập lại/token nâng quyền), bắt gõ lại tên thiết bị. */
export function DeleteDeviceDialog({ device, onClose }: { device: Device; onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  // 404: thiết bị đã biến mất => đóng hộp thoại cũng làm mới danh sách.
  const stale = useRef(false);
  const label = `${device.name} (${device.owner_username ?? t('pages.devices.unknownOwner')}, ${device.platform})`;
  return (
    <ConfirmDialog
      title={t('components.deleteDevice')}
      danger
      confirmLabel={t('components.deleteDevice')}
      confirmText={deleteConfirmText(device)}
      reauth="device-delete"
      describeError={(e) => {
        const r = describeDeleteError(e);
        if (r.stale) stale.current = true;
        return r.message;
      }}
      run={async () => {
        await api.deleteDevice(device.id);
        return t('deviceDelete.deletedResult', { name: device.name });
      }}
      onClose={(done) => onClose(done || stale.current)}
    >
      <p>
        <SafeTrans
          i18nKey="deviceDelete.intro"
          text={{ label, id: device.id, status: device.status }}
          components={{ strong: <strong />, code: <code /> }}
        />
      </p>
      <ul>
        <li>
          <SafeTrans i18nKey="deviceDelete.ruleCerts" components={{ strong: <strong /> }} />
        </li>
        <li>
          <SafeTrans i18nKey="deviceDelete.ruleGrants" components={{ strong: <strong /> }} />
        </li>
        <li>
          <SafeTrans i18nKey="deviceDelete.ruleIrreversible" components={{ strong: <strong />, code: <code /> }} />
        </li>
        <li>
          <SafeTrans i18nKey="deviceDelete.ruleAudit" components={{ code: <code /> }} />
        </li>
        <li>{t('deviceDelete.ruleRevokeInstead')}</li>
      </ul>
    </ConfirmDialog>
  );
}
