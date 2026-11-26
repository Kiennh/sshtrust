import { useState, type FormEvent } from 'react';
import { errorMessage } from '../api/client';
import type { Env, Server } from '../api/types';
import { validateAccount, validateServerForm, type ServerFormValues } from '../lib/validate';
import { ErrorBox, Modal } from './ui';
import { useAuth } from '../auth/AuthProvider';

interface Props {
  /** Có server => sửa (name khóa); không => tạo mới. */
  server?: Server;
  onClose: (changed: Server | null, info?: { removed: string[]; revoked: number }) => void;
}

export function ServerForm({ server, onClose }: Props) {
  const { api } = useAuth();
  const creating = !server;
  const [v, setV] = useState<ServerFormValues>({
    name: server?.name ?? '',
    hostname: server?.hostname ?? '',
    port: server ? String(server.port) : '22',
    env: server?.env ?? 'dev',
    description: server?.description ?? '',
    node_client: server?.node_client ?? '',
  });
  const [accountsText, setAccountsText] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [apiError, setApiError] = useState<string | undefined>();

  const set = <K extends keyof ServerFormValues>(k: K, val: ServerFormValues[K]) => setV((s) => ({ ...s, [k]: val }));

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const errs = validateServerForm(v, creating);
    let accounts = server?.accounts ?? [];
    if (creating) {
      accounts = [];
      for (const a of accountsText.split(/[\s,]+/).filter(Boolean)) {
        const msg = validateAccount(a, accounts);
        if (msg) {
          errs.accounts = `"${a}": ${msg}`;
          break;
        }
        accounts.push(a);
      }
    }
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    setApiError(undefined);
    const req = {
      name: v.name,
      hostname: v.hostname.trim(),
      port: v.port.trim() === '' ? 22 : Number(v.port),
      env: v.env,
      description: v.description,
      accounts,
      node_client: v.node_client.trim(),
    };
    try {
      if (server) {
        const r = await api.updateServer(server.id, req);
        onClose(r.server, { removed: r.removed_accounts, revoked: r.revoked_certs });
      } else {
        onClose(await api.createServer(req));
      }
    } catch (e) {
      setApiError(errorMessage(e));
      setBusy(false);
    }
  }

  return (
    <Modal title={creating ? 'Tạo server' : `Sửa server ${server.name}`} onClose={() => !busy && onClose(null)} wide>
      <form onSubmit={submit} noValidate>
        <label className="field">
          <span>Tên (không đổi được sau khi tạo)</span>
          <input
            value={v.name}
            disabled={!creating}
            onChange={(e) => set('name', e.target.value)}
            autoComplete="off"
            spellCheck={false}
            required
          />
          {errors.name && <small className="field-error">{errors.name}</small>}
        </label>
        <div className="row">
          <label className="field grow">
            <span>Hostname / IP</span>
            <input value={v.hostname} onChange={(e) => set('hostname', e.target.value)} spellCheck={false} required />
            {errors.hostname && <small className="field-error">{errors.hostname}</small>}
          </label>
          <label className="field">
            <span>Cổng</span>
            <input value={v.port} onChange={(e) => set('port', e.target.value)} inputMode="numeric" size={6} />
            {errors.port && <small className="field-error">{errors.port}</small>}
          </label>
          <label className="field">
            <span>Môi trường</span>
            <select value={v.env} onChange={(e) => set('env', e.target.value as Env)}>
              <option value="dev">dev</option>
              <option value="staging">staging</option>
              <option value="prod">prod</option>
            </select>
          </label>
        </div>
        {v.env === 'prod' && (
          <p className="alert alert-warn">
            Môi trường prod: mọi quyền vào server này đều nhạy cảm (step-up MFA, cert TTL ngắn, bắt buộc khóa phần cứng).
          </p>
        )}
        <label className="field">
          <span>Mô tả</span>
          <textarea value={v.description} onChange={(e) => set('description', e.target.value)} rows={2} />
          {errors.description && <small className="field-error">{errors.description}</small>}
        </label>
        <label className="field">
          <span>Node client (Keycloak client ID của sshtrust-node, để trống nếu chưa gán)</span>
          <input value={v.node_client} onChange={(e) => set('node_client', e.target.value)} spellCheck={false} />
          {errors.node_client && <small className="field-error">{errors.node_client}</small>}
        </label>
        {creating && (
          <label className="field">
            <span>Account ban đầu (phân tách bằng dấu phẩy hoặc khoảng trắng; có thể thêm sau)</span>
            <input value={accountsText} onChange={(e) => setAccountsText(e.target.value)} spellCheck={false} />
            {errors.accounts && <small className="field-error">{errors.accounts}</small>}
          </label>
        )}
        <ErrorBox message={apiError} />
        <div className="modal-actions">
          <button type="button" className="btn" disabled={busy} onClick={() => onClose(null)}>
            Hủy
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Đang lưu…' : creating ? 'Tạo server' : 'Lưu'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
