import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import { describeApiError, toShownError, type ShownError } from '../lib/apiErrors';
import { runWithReauthOnDemand } from '../lib/reauthFlow';
import type { KeycloakAccess, ReauthPurpose } from '../lib/reauth';
import { CANCELLED, useDangerous } from '../lib/useDangerous';
import { ShownErrorBox } from './ElevateAction';
import { Alert, Field, Modal } from './ui';

/** Kết quả có sắc thái: warn khi thành công nhưng cần người dùng lưu ý; error khi cần xử lý ngay (cảnh báo nguy hiểm). */
export interface ConfirmOutcome {
  outcome: true;
  kind: 'ok' | 'warn' | 'error';
  node: ReactNode;
}
type RunResult = ReactNode | ConfirmOutcome | void;
const isOutcome = (x: unknown): x is ConfirmOutcome => typeof x === 'object' && x !== null && 'outcome' in x;

interface Props {
  title: string;
  /** Mô tả đối tượng và hậu quả: luôn hiển thị trước khi xác nhận. */
  children: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  /** Bắt người dùng gõ lại chuỗi này (vd. tên server) mới cho xác nhận. */
  confirmText?: string;
  /** Thực hiện hành động; giá trị trả về (nếu có) hiển thị làm kết quả. */
  run: (retry?: boolean) => Promise<RunResult>;
  /**
   * Thao tác UI tưởng không nguy hiểm nhưng CA vẫn có thể đòi đăng nhập lại (401 reauth_required): xử lý như thao tác
   * nguy hiểm (đăng nhập lại/token nâng quyền, thử lại một lần) và gọi `run(true)` ở lần chạy lại (nơi gọi phải dùng token nâng quyền).
   */
  reauthOnDemand?: ReauthPurpose;
  /** Thao tác nguy hiểm: yêu cầu đăng nhập gần đây / token nâng quyền (kiểm tra trước + reauth_required của CA, thử lại một lần). */
  reauth?: ReauthPurpose;
  /** Thao tác gọi Keycloak qua CA: 403 keycloak_forbidden nêu rõ quyền cần có. */
  keycloak?: KeycloakAccess;
  /** Vô hiệu nút xác nhận (vd. form trong hộp thoại chưa hợp lệ). */
  confirmDisabled?: boolean;
  /** Diễn giải lỗi riêng của thao tác; trả null/undefined => dùng thông điệp chuẩn. */
  describeError?: (e: unknown) => string | null | undefined;
  /** done = true khi hành động đã thành công => nơi gọi làm mới dữ liệu. */
  onClose: (done: boolean) => void;
}

export function ConfirmDialog({ title, children, confirmLabel, danger, confirmText, confirmDisabled, describeError, reauth, reauthOnDemand, keycloak = 'clients', run, onClose }: Props) {
  const { t } = useTranslation();
  const dangerous = useDangerous(reauth ?? reauthOnDemand);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ShownError | undefined>();
  const [result, setResult] = useState<{ node: ReactNode; kind: ConfirmOutcome['kind'] } | null>(null);
  const [typed, setTyped] = useState('');

  const canConfirm = !busy && !confirmDisabled && (!confirmText || typed === confirmText);

  async function go() {
    setError(undefined);
    setBusy(true);
    try {
      // Thao tác nguy hiểm: token nâng quyền/đăng nhập lại + thử lại đúng một lần khi CA trả reauth_required.
      const node: RunResult | typeof CANCELLED = reauth
        ? await dangerous.run(() => run())
        : reauthOnDemand
          ? await runWithReauthOnDemand<RunResult>(dangerous.run, (retry) => run(retry))
          : await run();
      if (node === CANCELLED) return;
      setResult(isOutcome(node) ? { node: node.node, kind: node.kind } : { node: node ?? null, kind: 'ok' });
    } catch (e) {
      setError(toShownError(e, describeError?.(e) ?? describeApiError(e, keycloak)));
    } finally {
      setBusy(false);
    }
  }

  if (result) {
    return (
      <Modal title={t('components.done')} onClose={() => onClose(true)}>
        <div className="modal-body">
          <Alert kind={result.kind}>{result.node ?? t('components.confirmDone')}</Alert>
        </div>
        <div className="modal-footer">
          <button type="button" className="btn btn-primary" autoFocus onClick={() => onClose(true)}>
            {t('common.close')}
          </button>
        </div>
      </Modal>
    );
  }

  return (
    <>
      <Modal title={title} status={danger ? 'danger' : undefined} onClose={() => !busy && onClose(false)}>
        <div className="modal-body">
          <div className="mb-3">{children}</div>
          {confirmText && (
            <Field label={t('components.typeToConfirm', { text: confirmText })}>
              <input className="form-control" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
            </Field>
          )}
          <ShownErrorBox error={error} onElevated={go} />
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" disabled={busy} onClick={() => onClose(false)}>
            {t('portal.cancel')}
          </button>
          <button
            type="button"
            className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
            disabled={!canConfirm}
            onClick={go}
          >
            {busy ? t('components.processing') : confirmLabel}
          </button>
        </div>
      </Modal>
      {dangerous.dialog}
    </>
  );
}

/**
 * Thông điệp chuẩn cho kết quả thu hồi cert. `hosts` là `revoked_host_certs` (0.13.0): chỉ hiện khi CA trả trường này.
 */
export function RevokedCerts({ n, hosts, prefix }: { n: number; hosts?: number; prefix?: string }) {
  return (
    <>
      {prefix ? `${prefix} ` : ''}
      <SafeTrans i18nKey="revokedCerts.certs" values={{ n }} components={{ strong: <strong /> }} />
      {typeof hosts === 'number' && (
        <>
          {' '}
          <SafeTrans i18nKey="revokedCerts.hostCerts" values={{ hosts }} components={{ strong: <strong /> }} />
        </>
      )}
    </>
  );
}
