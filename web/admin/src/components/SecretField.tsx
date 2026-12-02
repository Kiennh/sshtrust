import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Icon } from './ui';

/** Hiển thị secret một lần: ẩn mặc định, có nút hiện/ẩn và sao chép. Không ghi secret vào log/URL/storage. */
export function SecretField({ label, secret }: { label: string; secret: string }) {
  const { t } = useTranslation();
  const [shown, setShown] = useState(false);
  const [copied, setCopied] = useState<'idle' | 'done' | 'failed'>('idle');
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  async function copy() {
    let ok = false;
    try {
      await navigator.clipboard.writeText(secret);
      ok = true;
    } catch {
      ok = false;
    }
    setCopied(ok ? 'done' : 'failed');
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied('idle'), 3000);
  }

  return (
    <div className="mb-3">
      <label className="form-label" htmlFor="node-client-secret">
        {label}
      </label>
      <div className="input-group">
        <input
          id="node-client-secret"
          className="form-control font-monospace"
          type={shown ? 'text' : 'password'}
          value={secret}
          readOnly
          autoComplete="off"
          spellCheck={false}
        />
        <button type="button" className="btn" onClick={() => setShown((s) => !s)} aria-pressed={shown}>
          {shown ? t('secretField.hide') : t('secretField.show')}
        </button>
        <button type="button" className="btn" onClick={copy}>
          <Icon name={copied === 'done' ? 'check' : 'copy'} />
          <span className="ms-1">{copied === 'done' ? t('copy.done') : t('copy.copy')}</span>
        </button>
      </div>
      <div role="status" className="small text-secondary">
        {copied === 'failed' && t('copy.failedSecret')}
      </div>
    </div>
  );
}
