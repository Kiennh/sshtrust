import { useRef } from 'react';
import type { HostAllowEntry } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { describeAffected, describeRemoveError, formatServer, removeNote } from '../lib/hostAllow';
import { ConfirmDialog, type ConfirmOutcome } from './ConfirmDialog';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';

/**
 * Hộp thoại "Gỡ mẫu host_allow": thao tác nguy hiểm (đăng nhập lại/token nâng quyền). Nêu đối tượng và hậu quả:
 * liệt kê server sẽ không còn xin được host certificate MỚI; chứng chỉ đã cấp vẫn hợp lệ tới khi hết hạn.
 */
export function HostAllowRemoveDialog({ entry, onClose }: { entry: HostAllowEntry; onClose: (done: boolean) => void }) {
  const { api } = useAuth();
  const { t } = useTranslation();
  // 404 (đã bị gỡ ở nơi khác): đóng hộp thoại cũng tải lại danh sách.
  const stale = useRef(false);
  const affected = entry.affected_if_removed;
  return (
    <ConfirmDialog
      title={t('hostAllowRemove.title')}
      danger
      confirmLabel={t('hostAllowRemove.confirm')}
      reauth="host-allow-remove"
      describeError={(e) => {
        const r = describeRemoveError(e);
        if (r.stale) stale.current = true;
        return r.message;
      }}
      run={async (): Promise<ConfirmOutcome> => {
        const r = await api.removeHostAllow(entry.pattern);
        return {
          outcome: true,
          kind: r.affected_servers.length > 0 ? 'warn' : 'ok',
          node: (
            <>
              <p className="mb-2">
                <SafeTrans i18nKey="hostAllowRemove.removed" text={{ pattern: r.pattern }} components={{ code: <code /> }} />
              </p>
              <p className="mb-2">{describeAffected(r.affected_servers, 'past')}</p>
              {r.affected_servers.length > 0 && (
                <ul className="mb-2">
                  {r.affected_servers.map((s) => (
                    <li key={s.id}>{formatServer(s)}</li>
                  ))}
                </ul>
              )}
              <p className="mb-0">{removeNote()}</p>
            </>
          ),
        };
      }}
      onClose={(done) => onClose(done || stale.current)}
    >
      <p>
        {entry.created_by_username ? <SafeTrans i18nKey="hostAllowRemoveBody.introBy" text={{ pattern: entry.pattern, by: entry.created_by_username }} components={{ code: <code /> }} /> : <SafeTrans i18nKey="hostAllowRemoveBody.intro" text={{ pattern: entry.pattern }} components={{ code: <code /> }} />}
      </p>
      <p>
        <strong>{describeAffected(affected, 'future')}</strong>
      </p>
      {affected.length > 0 && (
        <ul>
          {affected.map((s) => (
            <li key={s.id}>{formatServer(s)}</li>
          ))}
        </ul>
      )}
      <ul>
        <li>
          <SafeTrans i18nKey="hostAllowRemoveBody.ruleNewOnly" components={{ strong: <strong /> }} />
        </li>
        <li>
          <SafeTrans i18nKey="hostAllowRemoveBody.ruleRejected" components={{ code: <code /> }} />
        </li>
        <li>{t('hostAllowRemoveBody.ruleReadd')}</li>
      </ul>
    </ConfirmDialog>
  );
}
