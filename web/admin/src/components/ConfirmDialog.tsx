import { useState, type ReactNode } from 'react';
import { describeApiError, toShownError, type ShownError } from '../lib/apiErrors';
import type { KeycloakAccess, ReauthPurpose } from '../lib/reauth';
import { CANCELLED, useDangerous } from '../lib/useDangerous';
import { ShownErrorBox } from './ElevateAction';
import { Alert, Field, Modal } from './ui';

/** Kết quả có sắc thái: warn khi thành công nhưng cần người dùng lưu ý. */
export interface ConfirmOutcome {
  outcome: true;
  kind: 'ok' | 'warn';
  node: ReactNode;
}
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
  run: () => Promise<ReactNode | ConfirmOutcome | void>;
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

export function ConfirmDialog({ title, children, confirmLabel, danger, confirmText, confirmDisabled, describeError, reauth, keycloak = 'clients', run, onClose }: Props) {
  const dangerous = useDangerous(reauth);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ShownError | undefined>();
  const [result, setResult] = useState<{ node: ReactNode; kind: 'ok' | 'warn' } | null>(null);
  const [typed, setTyped] = useState('');

  const canConfirm = !busy && !confirmDisabled && (!confirmText || typed === confirmText);

  async function go() {
    setError(undefined);
    setBusy(true);
    try {
      // Thao tác nguy hiểm: token nâng quyền/đăng nhập lại + thử lại đúng một lần khi CA trả reauth_required.
      const node = reauth ? await dangerous.run(run) : await run();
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
      <Modal title="Hoàn tất" onClose={() => onClose(true)}>
        <div className="modal-body">
          <Alert kind={result.kind}>{result.node ?? 'Thao tác đã thực hiện thành công.'}</Alert>
        </div>
        <div className="modal-footer">
          <button type="button" className="btn btn-primary" autoFocus onClick={() => onClose(true)}>
            Đóng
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
            <Field label={<>Gõ <code>{confirmText}</code> để xác nhận</>}>
              <input className="form-control" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
            </Field>
          )}
          <ShownErrorBox error={error} onElevated={go} />
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" disabled={busy} onClick={() => onClose(false)}>
            Hủy
          </button>
          <button
            type="button"
            className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
            disabled={!canConfirm}
            onClick={go}
          >
            {busy ? 'Đang xử lý…' : confirmLabel}
          </button>
        </div>
      </Modal>
      {dangerous.dialog}
    </>
  );
}

/** Thông điệp chuẩn cho kết quả thu hồi cert. */
export function RevokedCerts({ n, prefix }: { n: number; prefix?: string }) {
  return (
    <>
      {prefix ? `${prefix} ` : ''}
      Đã thu hồi <strong>{n}</strong> chứng chỉ đang chạy (đưa vào KRL).
    </>
  );
}
