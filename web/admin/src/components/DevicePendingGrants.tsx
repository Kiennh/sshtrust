import type { Env } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import {
  moreText,
  PENDING_GRANTS_FETCH_LIMIT,
  pendingGrantsUnavailable,
  summarizePendingGrants,
} from '../lib/pendingGrants';
import { useAsync } from '../lib/useAsync';
import { Alert, Badge } from './ui';
import { useTranslation } from 'react-i18next';

/**
 * Khối trong hộp xác nhận duyệt thiết bị: các quyền cấp RIÊNG cho thiết bị (grant subject_type=device) sẽ có hiệu lực
 * ngay khi duyệt. Chỉ để thông tin: lỗi tra cứu (mạng/403) hiện cảnh báo, KHÔNG chặn việc duyệt.
 */
export function DevicePendingGrants({ deviceId }: { deviceId: string }) {
  const { api } = useAuth();
  const { t } = useTranslation();
  const state = useAsync(async () => {
    // Env của server chỉ để tô cảnh báo prod; không tra được thì bỏ qua (grant không mang env).
    const [page, envs] = await Promise.all([
      api.listGrantsPage({ subject_type: 'device', subject: deviceId }, { limit: PENDING_GRANTS_FETCH_LIMIT }),
      api
        .listServers()
        .then((ss) => new Map<string, Env>(ss.map((s) => [s.id, s.env])))
        .catch(() => undefined),
    ]);
    return summarizePendingGrants(page.items, page.total, envs);
  }, [api, deviceId]);

  if (state.loading && !state.data) {
    return <p className="text-secondary small">{t('devicePendingGrants.checking')}</p>;
  }
  if (!state.data) return <Alert kind="warn">{pendingGrantsUnavailable()}</Alert>;

  const s = state.data;
  return (
    <div data-testid="device-pending-grants">
      <Alert kind={s.active === 0 ? 'info' : 'warn'} strong={s.risky}>
        <strong>{s.headline}</strong>
        {s.items.length > 0 && (
          <ul className="mb-0 mt-1">
            {s.items.map((i) => (
              <li key={i.id}>
                <code>{i.text}</code> {i.root && <Badge kind="bad">root</Badge>} {i.prod && <Badge kind="env-prod">prod</Badge>}
              </li>
            ))}
            {s.more > 0 && <li>{moreText(s.more)}</li>}
          </ul>
        )}
        {s.riskWarnings.map((w) => (
          <div key={w} className="mt-2">
            <strong>{t('devicePendingGrantsNote.attention', { text: w })}</strong>
          </div>
        ))}
        {s.notes.map((n) => (
          <div key={n} className="small mt-1">
            {n}
          </div>
        ))}
      </Alert>
    </div>
  );
}
