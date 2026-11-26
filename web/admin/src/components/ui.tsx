import { useEffect, useRef, type ReactNode } from 'react';
import { STATUS_LABELS } from '../lib/format';

export function Loading({ text = 'Đang tải…' }: { text?: string }) {
  return <p className="muted" role="status">{text}</p>;
}

export function ErrorBox({ message, onRetry }: { message?: string; onRetry?: () => void }) {
  if (!message) return null;
  return (
    <div className="alert alert-error" role="alert">
      <span>{message}</span>
      {onRetry && (
        <button type="button" className="btn btn-small" onClick={onRetry}>
          Thử lại
        </button>
      )}
    </div>
  );
}

export function Alert({ kind = 'info', children }: { kind?: 'info' | 'warn' | 'error' | 'ok'; children: ReactNode }) {
  return (
    <div className={`alert alert-${kind}`} role={kind === 'error' ? 'alert' : 'note'}>
      <div>{children}</div>
    </div>
  );
}

export function Badge({ kind, children, title }: { kind?: string; children: ReactNode; title?: string }) {
  return (
    <span className={`badge ${kind ? `badge-${kind}` : ''}`} title={title}>
      {children}
    </span>
  );
}

export function EnvBadge({ env }: { env: string }) {
  return <Badge kind={`env-${env}`}>{env}</Badge>;
}

export function StatusBadge({ status }: { status: string }) {
  const kind = status === 'active' ? 'ok' : status === 'pending' ? 'warn' : 'bad';
  return <Badge kind={kind}>{STATUS_LABELS[status] ?? status}</Badge>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="muted empty">{children}</p>;
}

export function TableWrap({ children }: { children: ReactNode }) {
  return <div className="table-wrap">{children}</div>;
}

export function Modal({
  title,
  children,
  onClose,
  wide,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    return () => {
      if (d?.open) d.close();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className={wide ? 'wide' : undefined}
      aria-labelledby="modal-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div className="modal-body">
        <h2 id="modal-title">{title}</h2>
        {children}
      </div>
    </dialog>
  );
}
