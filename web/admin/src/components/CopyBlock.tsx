import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Icon } from './ui';

/** Khối lệnh có nút "Sao chép"; không vỡ khi Clipboard API không khả dụng (ví dụ HTTP không an toàn). */
export function CopyBlock({ label, text, disabled }: { label: string; text: string; disabled?: boolean }) {
  const { t } = useTranslation();
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  async function copy() {
    if (disabled) return;
    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = false;
    }
    setState(ok ? 'done' : 'failed');
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState('idle'), 3000);
  }

  return (
    <div className="mb-3">
      <div className="d-flex align-items-center justify-content-between gap-2">
        <span className="form-label mb-0">{label}</span>
        <button type="button" className="btn btn-sm" onClick={copy} disabled={disabled}>
          <Icon name={state === 'done' ? 'check' : 'copy'} />
          <span className="ms-1">{state === 'done' ? t('copy.done') : t('copy.copy')}</span>
        </button>
      </div>
      <pre
        className={disabled ? 'text-secondary' : undefined}
        style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', ...(disabled ? { opacity: 0.45, userSelect: 'none' } : {}) }}
        aria-disabled={disabled || undefined}
      >
        <code>{text}</code>
      </pre>
      <div role="status" className="small text-secondary">
        {state === 'failed' && t('copy.failedBlock')}
      </div>
    </div>
  );
}
