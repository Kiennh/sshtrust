import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import type { InstallSession, Server } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { useFeatures } from '../auth/useFeatures';
import { toShownError, type ShownError } from '../lib/apiErrors';
import { buildUninstallCommand } from '../lib/installCommand';
import { installLinkWarning } from '../lib/installLinkWarning';
import { canRotateNodeSecret } from '../lib/nodeSecret';
import { CANCELLED, useDangerous } from '../lib/useDangerous';
import {
  describeInstallSessionError,
  formatRemaining,
  phaseAnnouncement,
  remainingSeconds,
  sessionDeadline,
  sessionPhase,
} from '../lib/installSession';
import { CopyBlock } from './CopyBlock';
import { ShownErrorBox } from './ElevateAction';
import { Alert, Icon } from './ui';

interface Live {
  session: InstallSession;
  deadline: number;
}

/**
 * Khối "Cài node": tạo lệnh cài một dòng (dùng một lần) từ CA và đếm ngược hạn dùng.
 * Lệnh chứa token nên chỉ nằm trong state của component này: không lưu storage/URL/log; đóng
 * hộp thoại hay rời trang là mất (tạo lại được).
 */
export function InstallSessionCard({
  server,
  publicUrl,
  autoStart,
  onDone,
}: {
  server: Server;
  publicUrl: string;
  /** Tự tạo lệnh khi hiển thị lần đầu (ngay sau khi tạo server có client Keycloak tự tạo). */
  autoStart?: boolean;
  onDone?: () => void;
}) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const { features } = useFeatures();
  const dangerous = useDangerous('install-session');
  const { run } = dangerous;
  const [live, setLive] = useState<Live | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ShownError | undefined>();
  const [now, setNow] = useState(() => Date.now());
  const mounted = useRef(false);
  const started = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const create = useCallback(async () => {
    setError(undefined);
    setBusy(true);
    try {
      // Lệnh cài chứa thông tin xác thực của node: thao tác nguy hiểm (token nâng quyền/đăng nhập gần đây).
      const session = await run(() => api.createInstallSession(server.id));
      if (!mounted.current || session === CANCELLED) return;
      const received = Date.now();
      setNow(received);
      setLive({ session, deadline: sessionDeadline(session, received) });
    } catch (e) {
      if (mounted.current) setError(toShownError(e, describeInstallSessionError(e)));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }, [api, server.id, run]);

  useEffect(() => {
    if (autoStart && !started.current) {
      started.current = true;
      void create();
    }
  }, [autoStart, create]);

  const remaining = live ? remainingSeconds(live.deadline, now) : 0;
  const phase = sessionPhase(remaining);
  const expired = !!live && phase === 'expired';

  // Đồng hồ cập nhật mỗi giây, dừng khi hết hạn hoặc chưa có lệnh.
  const ticking = !!live && !expired;
  useEffect(() => {
    if (!ticking) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [ticking]);

  const uninstall = buildUninstallCommand(publicUrl);
  const announcement = live ? phaseAnnouncement(phase) : '';
  const warning = installLinkWarning(features, server);
  const canRotate = canRotateNodeSecret(features, server);

  return (
    <div>
      {dangerous.dialog}
      <h3 className="h4 mb-2">{t('installCard.heading')}</h3>
      <p>
        <SafeTrans i18nKey="installCard.intro" text={{ name: server.name, hostname: server.hostname }} components={{ strong: <strong /> }} />
      </p>

      <Alert kind="warn">
        <SafeTrans i18nKey="installSessionCard.oneTimeAlert" components={{ strong: <strong /> }} />
      </Alert>
      <ShownErrorBox error={error} onElevated={create} />

      {!live && (
        <button type="button" className="btn btn-primary mb-3" onClick={create} disabled={busy}>
          {busy ? (
            <>
              <span className="spinner-border spinner-border-sm me-2" aria-hidden="true" />
              {t('installCard.creating')}
            </>
          ) : (
            <>
              <Icon name="terminal-2" />
              <span className="ms-1">{t('installCard.create')}</span>
            </>
          )}
        </button>
      )}

      {live && (
        <>
          <CopyBlock label={t('installCard.commandLabel')} text={live.session.command} disabled={expired} />
          {!expired && (
            <Alert kind="warn" strong>
              <strong>{warning.headline}</strong>
              <ul className="mb-1 mt-1 ps-3">
                {warning.points.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
              <span className="small">{warning.suspicion}</span>
            </Alert>
          )}
          <div className="d-flex flex-wrap align-items-center gap-2 mb-3">
            {expired ? (
              <span className="badge bg-red-lt">{t('installCard.expiredBadge')}</span>
            ) : (
              <span className={`badge ${phase === 'expiring' ? 'bg-yellow-lt' : 'bg-green-lt'}`}>
                <SafeTrans
                  i18nKey="installCard.remaining"
                  text={{ time: formatRemaining(remaining) }}
                  components={{ mono: <span className="font-monospace" /> }}
                />
              </span>
            )}
            <button type="button" className={`btn btn-sm ${expired ? 'btn-primary' : ''}`} onClick={create} disabled={busy}>
              <Icon name="refresh" />
              <span className="ms-1">{busy ? t('installCard.creatingShort') : t('installCard.createNew')}</span>
            </button>
            {!expired && <span className="small text-secondary">{t('installCard.oldCancelled')}</span>}
          </div>
          {/* Chỉ đổi nội dung khi sắp hết hạn/đã hết hạn: đồng hồ hiển thị không bị đọc mỗi giây. */}
          <div className="visually-hidden" role="status" aria-live="polite">
            {announcement}
          </div>
        </>
      )}

      <p className="small text-secondary">
        <SafeTrans i18nKey="installCard.leakNote" components={{ strong: <strong /> }} />{' '}
        {canRotate ? (
          <SafeTrans i18nKey="installCard.rotateHint" components={{ strong: <strong /> }} />
        ) : (
          t('installCard.noRotateHint')
        )}{' '}
        {t('installCard.onlySshtrustClient')}
      </p>

      <p className="mb-1">{t('installCard.expectedResult')}</p>
      <ul className="small">
        <li>
          <SafeTrans i18nKey="installCard.successLine" components={{ code: <code /> }} />
        </li>
        <li>
          <SafeTrans i18nKey="installCard.failLine" components={{ code: <code /> }} />
        </li>
      </ul>
      <p className="mb-1">{t('installCard.afterInstall')}</p>
      <ul className="small">
        <li>
          <SafeTrans
            i18nKey="installCard.grantLine"
            components={{ link: <Link to={`/grants?server=${server.id}`} onClick={onDone} /> }}
          />
        </li>
        <li>
          {server.accounts.length ? (
            <SafeTrans i18nKey="installCard.accountLineWithList" text={{ accounts: server.accounts.join(', ') }} />
          ) : (
            t('installCard.accountLine')
          )}
        </li>
      </ul>

      {uninstall && (
        <details className="mt-3">
          <summary className="mb-2">{t('installCard.uninstallSummary')}</summary>
          <p className="small text-secondary mb-2">
            <SafeTrans i18nKey="installCard.uninstallDesc" components={{ code: <code /> }} />
          </p>
          <CopyBlock label={t('installCard.uninstallLabel')} text={uninstall} />
        </details>
      )}
    </div>
  );
}
