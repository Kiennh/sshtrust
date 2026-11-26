import { useEffect, useRef, useState } from 'react';
import { Alert, Icon } from './ui';
import { buildInstallCommand } from '../lib/installCommand';

/** Khối lệnh có nút "Sao chép"; không vỡ khi Clipboard API không khả dụng (ví dụ HTTP không an toàn). */
function CopyBlock({ label, text }: { label: string; text: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  async function copy() {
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
        <button type="button" className="btn btn-sm" onClick={copy}>
          <Icon name={state === 'done' ? 'check' : 'copy'} />
          <span className="ms-1">{state === 'done' ? 'Đã chép' : 'Sao chép'}</span>
        </button>
      </div>
      <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
        <code>{text}</code>
      </pre>
      <div role="status" className="small text-secondary">
        {state === 'failed' && 'Không sao chép được (trình duyệt chặn clipboard). Hãy bôi đen lệnh ở trên rồi chép thủ công.'}
      </div>
    </div>
  );
}

/** Khối "Cài đặt trên server": lệnh cài node điền sẵn node_client và tên server. Không có secret. */
export function InstallCard({ caUrl, nodeClient, serverName, onEdit }: { caUrl: string; nodeClient: string; serverName: string; onEdit: () => void }) {
  const r = buildInstallCommand({ caUrl, nodeClient, serverName });
  const missingClient = !r.ok && !nodeClient.trim();

  return (
    <>
      <h2 className="h3 mt-4 mb-3">Cài đặt trên server</h2>
      <div className="card mb-3">
        <div className="card-body">
          {!r.ok ? (
            <Alert kind={missingClient ? 'warn' : 'error'}>
              {r.error}{' '}
              <button type="button" className="btn btn-sm ms-2" onClick={onEdit}>
                Sửa server
              </button>
            </Alert>
          ) : (
            <>
              <p className="text-secondary small">
                Chạy lệnh dưới đây trên server SSH <strong>{serverName}</strong> (cần quyền sudo).
              </p>
              <CopyBlock label="Lệnh cài đặt" text={r.install} />
              <ul className="small text-secondary mb-3">
                <li>
                  Tạo client Keycloak riêng cho node <code>{nodeClient}</code>: confidential, chỉ bật <em>Service accounts</em>.
                </li>
                <li>
                  Trước khi chạy, đặt secret của client vào file <code>/etc/sshtrust/node-client-secret</code> trên server (chủ sở hữu root,
                  quyền <code>0600</code>). Không đưa secret vào lệnh; portal không hiển thị secret.
                </li>
                <li>
                  Thêm <code>--dry-run</code> để xem trước mà không thay đổi gì; gỡ cài đặt bằng lệnh bên dưới.
                </li>
              </ul>
              <CopyBlock label="Xem trước (dry-run)" text={r.dryRun} />
              <CopyBlock label="Gỡ cài đặt" text={r.uninstall} />
            </>
          )}
        </div>
      </div>
    </>
  );
}
