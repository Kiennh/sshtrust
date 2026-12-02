import { useEffect, useState } from 'react';
import { UserManager } from 'oidc-client-ts';
import { CenterCard } from '../components/ui';
import type { AppConfig } from '../config';
import { useTranslation } from 'react-i18next';
import { tKey } from '../i18n';

let done: Promise<void> | null = null;

/**
 * Trang đích của popup đăng nhập nâng quyền (/auth/popup-callback). Chỉ chuyển URL (có code/state) về cửa sổ
 * đã mở popup bằng postMessage rồi tự đóng; cửa sổ chính mới đổi code lấy token (token không bao giờ qua đây).
 * Không dựng AuthProvider nên không kích hoạt đăng nhập của phiên thường trong cửa sổ này.
 */
export function PopupCallback({ config }: { config: AppConfig }) {
  const { t } = useTranslation();
  const [error, setError] = useState('');
  useEffect(() => {
    // Chỉ cần instance để gọi signinPopupCallback; không đọc hay ghi storage.
    done ??= new UserManager({
      authority: config.oidcIssuer,
      client_id: config.oidcElevatedClientId ?? config.oidcClientId,
      redirect_uri: window.location.origin + window.location.pathname,
    }).signinPopupCallback();
    done.catch(() => setError(tKey('authFlow.popupResultFailed')));
  }, [config]);
  return (
    <CenterCard title={t('authFlow.popupTitle')}>
      <p className="text-secondary mb-0" role={error ? 'alert' : 'status'}>
        {error || t('authFlow.popupClosing')}
      </p>
    </CenterCard>
  );
}
