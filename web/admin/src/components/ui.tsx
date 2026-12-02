import { useEffect, useRef, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { statusLabel } from '../lib/format';

export function Icon({ name }: { name: string }) {
  return <i className={`ti ti-${name}`} aria-hidden="true" />;
}

export function Loading({ text }: { text?: string }) {
  const { t } = useTranslation();
  text ??= t('common.loading');
  return (
    <div className="text-secondary d-flex align-items-center gap-2 py-3" role="status">
      <span className="spinner-border spinner-border-sm" aria-hidden="true" />
      <span>{text}</span>
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message?: string; onRetry?: () => void }) {
  const { t } = useTranslation();
  if (!message) return null;
  return (
    <div className="alert alert-danger d-flex align-items-center justify-content-between gap-3" role="alert">
      <span>{message}</span>
      {onRetry && (
        <button type="button" className="btn btn-sm btn-outline-danger" onClick={onRetry}>
          {t('common.retry')}
        </button>
      )}
    </div>
  );
}

const ALERT_CLASS = { info: 'alert-info', warn: 'alert-warning', error: 'alert-danger', ok: 'alert-success' } as const;

export function Alert({
  kind = 'info',
  strong,
  children,
}: {
  kind?: keyof typeof ALERT_CLASS;
  /** Nhấn mạnh (nền đặc) cho cảnh báo rủi ro. */
  strong?: boolean;
  children: ReactNode;
}) {
  return (
    <div className={`alert ${ALERT_CLASS[kind]}${strong ? ' alert-important' : ''}`} role={kind === 'error' || strong ? 'alert' : 'note'}>
      <div>{children}</div>
    </div>
  );
}

const BADGE_CLASS: Record<string, string> = {
  ok: 'bg-green-lt',
  warn: 'bg-yellow-lt',
  bad: 'bg-red-lt',
  // Xác nhận phần cứng thủ công: cam (cần chú ý), cố ý KHÔNG dùng xanh lá như "đã xác minh".
  'attest-admin': 'bg-orange-lt',
  'env-prod': 'bg-red-lt',
  'env-staging': 'bg-yellow-lt',
  'env-dev': 'bg-blue-lt',
  'subject-group': 'bg-azure-lt',
  'subject-role': 'bg-purple-lt',
};

export function Badge({ kind, children, title }: { kind?: string; children: ReactNode; title?: string }) {
  return (
    <span className={`badge ${(kind && BADGE_CLASS[kind]) || 'bg-secondary-lt'} me-1`} title={title}>
      {children}
    </span>
  );
}

export function EnvBadge({ env }: { env: string }) {
  return <Badge kind={`env-${env}`}>{env}</Badge>;
}

export function StatusBadge({ status }: { status: string }) {
  const kind = status === 'active' ? 'ok' : status === 'pending' ? 'warn' : 'bad';
  return <Badge kind={kind}>{statusLabel(status)}</Badge>;
}

/** Màn hình trạng thái căn giữa kiểu trang đăng nhập Tabler. */
export function CenterCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="page page-center">
      <div className="container container-tight py-4">
        <div className="text-center mb-4">
          <span className="navbar-brand d-inline-flex align-items-center gap-2 fs-2">
            <Icon name="shield-lock" />
            SSHTrust
          </span>
        </div>
        <div className="card">
          <div className="card-body text-center">
            <h1 className="h2 mb-3">{title}</h1>
            {children}
          </div>
        </div>
      </div>
    </main>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="text-secondary text-center p-4">{children}</div>;
}

/** Card chứa bảng: dùng cùng `<table className={TABLE_CLASS}>`. */
export function TableWrap({ children }: { children: ReactNode }) {
  return (
    <div className="card mb-3">
      <div className="table-responsive">{children}</div>
    </div>
  );
}

export const TABLE_CLASS = 'table table-vcenter card-table';

/** Tiêu đề trang kiểu Tabler: breadcrumb (pretitle), tên trang và nhóm nút hành động. */
export function PageHeader({ title, pretitle, actions }: { title: ReactNode; pretitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-header d-print-none mb-3">
      <div className="row align-items-center g-2">
        <div className="col">
          {pretitle && <div className="page-pretitle">{pretitle}</div>}
          <h1 className="page-title">{title}</h1>
        </div>
        {actions && (
          <div className="col-12 col-md-auto ms-md-auto">
            <div className="btn-list">{actions}</div>
          </div>
        )}
      </div>
    </div>
  );
}

export function Crumbs({ parent, current }: { parent: { to: string; label: string }; current: string }) {
  const { t } = useTranslation();
  return (
    <nav aria-label={t('uiParts.breadcrumbAria')}>
      <ol className="breadcrumb breadcrumb-arrows">
        <li className="breadcrumb-item">
          <Link to={parent.to}>{parent.label}</Link>
        </li>
        <li className="breadcrumb-item active" aria-current="page">
          {current}
        </li>
      </ol>
    </nav>
  );
}

export function Datagrid({ children }: { children: ReactNode }) {
  return <div className="datagrid">{children}</div>;
}

export function DataItem({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="datagrid-item">
      <div className="datagrid-title">{title}</div>
      <div className="datagrid-content">{children}</div>
    </div>
  );
}

/** Card bao các bộ lọc (dạng form nếu có onSubmit). Các cột con dùng `Field className="col-..."`. */
export function FilterCard({ onSubmit, children }: { onSubmit?: (e: FormEvent) => void; children: ReactNode }) {
  const body = <div className="row g-3 align-items-end">{children}</div>;
  return (
    <div className="card mb-3">
      <div className="card-body">{onSubmit ? <form onSubmit={onSubmit}>{body}</form> : body}</div>
    </div>
  );
}

/** Nhãn bọc control (liên kết ngầm), kèm thông báo lỗi `invalid-feedback`. Control cần `ctl(error)` để hiện lỗi. */
export function Field({
  label,
  error,
  className = 'mb-3',
  children,
}: {
  label: ReactNode;
  error?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <label className={`d-block ${className}`}>
      <span className="form-label">{label}</span>
      {children}
      {error && <div className="invalid-feedback">{error}</div>}
    </label>
  );
}

/** Class cho input/select/textarea, thêm `is-invalid` khi có lỗi. */
export const ctl = (error?: string, base: 'form-control' | 'form-select' = 'form-control') => (error ? `${base} is-invalid` : base);

export function Check({
  type = 'checkbox',
  checked,
  onChange,
  inline,
  disabled,
  children,
}: {
  disabled?: boolean;
  type?: 'checkbox' | 'radio';
  checked: boolean;
  onChange: (checked: boolean) => void;
  inline?: boolean;
  children: ReactNode;
}) {
  return (
    <label className={`form-check${inline ? ' form-check-inline' : ''}`}>
      <input className="form-check-input" type={type} checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="form-check-label">{children}</span>
    </label>
  );
}

/**
 * Hộp thoại dùng `<dialog>` native (giữ focus trap, Escape, inert nền) nhưng dàn theo markup
 * `modal-dialog` / `modal-content` của Tabler. Nơi gọi tự đặt `modal-body` và `modal-footer`.
 */
export function Modal({
  title,
  children,
  onClose,
  wide,
  status,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  wide?: boolean;
  status?: 'danger';
}) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) {
      d.showModal();
      // Nút đóng (X) đứng đầu DOM: ưu tiên ô nhập, nếu không thì nút chính ở chân hộp thoại.
      d.querySelector<HTMLElement>('.modal-body :is(input, select, textarea):not([disabled]), .modal-footer .btn-primary:not([disabled])')?.focus();
    }
    return () => {
      if (d?.open) d.close();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className="native-modal"
      aria-labelledby="modal-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div className="modal position-static d-block h-auto overflow-visible">
        <div className={`modal-dialog${wide ? ' modal-lg' : ''}`}>
          <div className="modal-content">
            {status && <div className={`modal-status bg-${status}`} />}
            <div className="modal-header">
              <h2 className="modal-title" id="modal-title">
                {title}
              </h2>
              <button type="button" className="btn-close" aria-label={t('uiParts.close')} onClick={onClose} />
            </div>
            {children}
          </div>
        </div>
      </div>
    </dialog>
  );
}
