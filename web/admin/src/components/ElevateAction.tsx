import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useAuth } from '../auth/AuthProvider';
import type { ShownError } from '../lib/apiErrors';
import { elevateThenRetry } from '../lib/elevateRetry';
import { Alert } from './ui';

/**
 * Nút "Đăng nhập lấy quyền": mở popup đăng nhập client nâng quyền (token view-users + manage-clients, chỉ ở bộ nhớ)
 * rồi gọi `onElevated` để chạy lại thao tác vừa bị 403 keycloak_forbidden. Không hiện khi portal chưa cấu hình client
 * nâng quyền (VITE_OIDC_ELEVATED_CLIENT_ID).
 */
export function ElevateButton({ onElevated, small }: { onElevated: () => void | Promise<void>; small?: boolean }) {
  const { t } = useTranslation();
  const { elevatedEnabled, elevate } = useAuth();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | undefined>();
  if (!elevatedEnabled) return null;

  async function click() {
    if (busy) return;
    setBusy(true);
    setMsg(undefined);
    // elevate() chạy đồng bộ tới lúc mở popup (ngay trong cú bấm).
    const m = await elevateThenRetry(elevate, onElevated);
    setMsg(m ?? undefined);
    setBusy(false);
  }

  return (
    <div>
      <button type="button" className={`btn btn-primary${small ? ' btn-sm' : ''}`} disabled={busy} onClick={() => void click()}>
        {busy ? t('components.processing') : t('components.signInElevated')}
      </button>
      <span className="text-secondary small ms-2">
        {t('components.elevatedHint')}
      </span>
      {msg && (
        <div className="mt-2">
          <Alert kind="error">{msg}</Alert>
        </div>
      )}
    </div>
  );
}

/** Hộp lỗi: thông điệp + (khi sửa được bằng nâng quyền) nút "Đăng nhập lấy quyền" chạy lại thao tác. */
export function ShownErrorBox({ error, onElevated }: { error?: ShownError; onElevated: () => void | Promise<void> }) {
  if (!error) return null;
  return (
    <div className="alert alert-danger" role="alert">
      <div>{error.message}</div>
      {error.canElevate && (
        <div className="mt-2">
          <ElevateButton onElevated={onElevated} />
        </div>
      )}
    </div>
  );
}
