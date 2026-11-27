import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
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
      <h3 className="h4 mb-2">Cài node</h3>
      <p>
        Chạy một lệnh trên server <strong>{server.name}</strong> ({server.hostname}); lệnh dùng sẵn secret <strong>hiện tại</strong> của
        client node nên không cần đặt secret thủ công. Tạo lệnh <strong>không đổi secret</strong>: node đang chạy vẫn hoạt động bình
        thường.
      </p>

      <Alert kind="warn">
        Lệnh dùng <strong>một lần</strong> và chạy bằng <strong>quyền root</strong> trên server đích (Ubuntu 20.04+ hoặc Rocky Linux
        8/9). Mỗi server chỉ có một lệnh còn hiệu lực: tạo lệnh mới sẽ hủy lệnh cũ chưa dùng (không ảnh hưởng gì khác).
      </Alert>
      <ShownErrorBox error={error} onElevated={create} />

      {!live && (
        <button type="button" className="btn btn-primary mb-3" onClick={create} disabled={busy}>
          {busy ? (
            <>
              <span className="spinner-border spinner-border-sm me-2" aria-hidden="true" />
              Đang tạo lệnh…
            </>
          ) : (
            <>
              <Icon name="terminal-2" />
              <span className="ms-1">Tạo lệnh cài</span>
            </>
          )}
        </button>
      )}

      {live && (
        <>
          <CopyBlock label="Lệnh cài (dùng một lần)" text={live.session.command} disabled={expired} />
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
              <span className="badge bg-red-lt">Đã hết hạn</span>
            ) : (
              <span className={`badge ${phase === 'expiring' ? 'bg-yellow-lt' : 'bg-green-lt'}`}>
                Còn hiệu lực: <span className="font-monospace">{formatRemaining(remaining)}</span>
              </span>
            )}
            <button type="button" className={`btn btn-sm ${expired ? 'btn-primary' : ''}`} onClick={create} disabled={busy}>
              <Icon name="refresh" />
              <span className="ms-1">{busy ? 'Đang tạo…' : 'Tạo lệnh mới'}</span>
            </button>
            {!expired && <span className="small text-secondary">Lệnh cũ sẽ bị hủy.</span>}
          </div>
          {/* Chỉ đổi nội dung khi sắp hết hạn/đã hết hạn: đồng hồ hiển thị không bị đọc mỗi giây. */}
          <div className="visually-hidden" role="status" aria-live="polite">
            {announcement}
          </div>
        </>
      )}

      <p className="small text-secondary">
        Lệnh hết hạn hoặc bị thay không làm hỏng gì: node đang chạy vẫn hoạt động. Nhưng lệnh đã bị <strong>mở</strong> (kể cả
        bởi trình xem trước link) thì secret trong đó coi như đã lộ, vì phiên cài không đổi secret.{' '}
        {canRotate ? (
          <>
            Muốn đổi secret (nghi bị lộ) dùng nút <strong>Tạo lại secret</strong> ở đầu trang: secret cũ mất hiệu lực ngay và
            mọi lệnh chưa dùng bị hủy.
          </>
        ) : (
          <>Muốn đổi secret, nhờ quản trị Keycloak đặt lại secret của client node.</>
        )}{' '}
        Lệnh cài chỉ dùng được với client do SSHTrust tạo cho server này (client tạo tay bị CA từ chối).
      </p>

      <p className="mb-1">Kết quả mong đợi (cuối đầu ra của lệnh):</p>
      <ul className="small">
        <li>
          <code>✔ CÀI XONG</code>: node đã chạy và đồng bộ được với CA.
        </li>
        <li>
          <code>✘ LỖI ở bước …</code>: đọc tên bước báo lỗi, sửa rồi tạo lệnh mới và chạy lại.
        </li>
      </ul>
      <p className="mb-1">Sau khi cài xong:</p>
      <ul className="small">
        <li>
          Cấp quyền cho người dùng tại{' '}
          <Link to={`/grants?server=${server.id}`} onClick={onDone}>
            Quản lý quyền
          </Link>{' '}
          (hiệu lực trên server sau tối đa 1 phút).
        </li>
        <li>
          Account Unix tương ứng
          {server.accounts.length ? ` (${server.accounts.join(', ')})` : ''} phải tồn tại sẵn trên server: node chỉ ghi
          principals, không tạo user.
        </li>
      </ul>

      {uninstall && (
        <details className="mt-3">
          <summary className="mb-2">Gỡ cài đặt</summary>
          <p className="small text-secondary mb-2">Chạy trên server đích để gỡ <code>sshtrust-node</code> và cấu hình sshd đã ghi.</p>
          <CopyBlock label="Gỡ cài đặt (khi cần)" text={uninstall} />
        </details>
      )}
    </div>
  );
}
