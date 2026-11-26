import { useState, type ReactNode } from 'react';
import { errorMessage } from '../api/client';
import { Alert, ErrorBox, Modal } from './ui';

interface Props {
  title: string;
  /** Mô tả đối tượng và hậu quả: luôn hiển thị trước khi xác nhận. */
  children: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  /** Bắt người dùng gõ lại chuỗi này (vd. tên server) mới cho xác nhận. */
  confirmText?: string;
  /** Thực hiện hành động; giá trị trả về (nếu có) hiển thị làm kết quả. */
  run: () => Promise<ReactNode | void>;
  /** done = true khi hành động đã thành công => nơi gọi làm mới dữ liệu. */
  onClose: (done: boolean) => void;
}

export function ConfirmDialog({ title, children, confirmLabel, danger, confirmText, run, onClose }: Props) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<{ node: ReactNode } | null>(null);
  const [typed, setTyped] = useState('');

  const canConfirm = !busy && (!confirmText || typed === confirmText);

  async function go() {
    setBusy(true);
    setError(undefined);
    try {
      const node = await run();
      setResult({ node: node ?? null });
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  if (result) {
    return (
      <Modal title="Hoàn tất" onClose={() => onClose(true)}>
        <Alert kind="ok">{result.node ?? 'Thao tác đã thực hiện thành công.'}</Alert>
        <div className="modal-actions">
          <button type="button" className="btn btn-primary" autoFocus onClick={() => onClose(true)}>
            Đóng
          </button>
        </div>
      </Modal>
    );
  }

  return (
    <Modal title={title} onClose={() => !busy && onClose(false)}>
      <div className="confirm-body">{children}</div>
      {confirmText && (
        <label className="field">
          <span>
            Gõ <code>{confirmText}</code> để xác nhận
          </span>
          <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
        </label>
      )}
      <ErrorBox message={error} />
      <div className="modal-actions">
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
