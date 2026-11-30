import { useRef, useState, type FormEvent } from 'react';
import { describeApiError, toShownError, type ShownError } from '../lib/apiErrors';
import { CANCELLED, useDangerous } from '../lib/useDangerous';
import { runWithReauthOnDemand } from '../lib/reauthFlow';
import { serverCreateIsDangerous, serverUpdateIsDangerous } from '../lib/dangerous';
import { hostAllowActive, isHostAllowServerError } from '../lib/hostAllow';
import { updateRevokesHostCerts } from '../lib/hostCerts';
import { Link } from 'react-router-dom';
import type { Env, Server } from '../api/types';
import { canProvision } from '../lib/provision';
import { ENVS, ENV_CHANGE_NOTE, ENV_INFO } from '../lib/envInfo';
import { suggestNodeClient, validateAccount, validateServerForm, type ServerFormValues } from '../lib/validate';
import { ShownErrorBox } from './ElevateAction';
import { Alert, Check, Field, Modal, ctl } from './ui';
import { useAuth } from '../auth/AuthProvider';
import { useFeatures } from '../auth/useFeatures';

interface Props {
  /** Có server => sửa (name khóa); không => tạo mới. */
  server?: Server;
  /** secret (nếu có) chỉ đi qua tham số này vào state của nơi gọi; không lưu ở đâu khác. */
  onClose: (changed: Server | null, info?: { removed: string[]; revoked: number; revokedHosts?: number }, nodeClientSecret?: string) => void;
}

export function ServerForm({ server, onClose }: Props) {
  const { api } = useAuth();
  const dangerous = useDangerous('server-client');
  const creating = !server;
  const [v, setV] = useState<ServerFormValues>({
    name: server?.name ?? '',
    hostname: server?.hostname ?? '',
    address: server?.address ?? '',
    port: server ? String(server.port) : '22',
    env: server?.env ?? 'dev',
    description: server?.description ?? '',
    node_client: server?.node_client ?? '',
  });
  const [clientEdited, setClientEdited] = useState(false);
  const [accountsText, setAccountsText] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const { features } = useFeatures();
  const [provision, setProvision] = useState(true);
  const provisionAvailable = creating && features?.node_client_provisioning === true;
  const [busy, setBusy] = useState(false);
  const [apiError, setApiError] = useState<ShownError | undefined>();
  const [hostAllowHint, setHostAllowHint] = useState(false);

  const set = <K extends keyof ServerFormValues>(k: K, val: ServerFormValues[K]) => setV((s) => ({ ...s, [k]: val }));
  // Khi tạo mới, gợi ý node_client theo tên server cho tới khi người dùng tự sửa.
  const setName = (name: string) =>
    setV((s) => ({ ...s, name, node_client: creating && !clientEdited ? suggestNodeClient(name) : s.node_client }));

  async function submit(ev?: FormEvent) {
    ev?.preventDefault();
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
    setApiError(undefined);
    setHostAllowHint(false);
    const req = {
      name: v.name,
      hostname: v.hostname.trim(),
      // Luôn gửi (PUT thay thế toàn bộ): rỗng = xóa address. CA kiểm định dạng cuối cùng (400).
      address: v.address.trim(),
      port: v.port.trim() === '' ? 22 : Number(v.port),
      env: v.env,
      description: v.description,
      accounts,
      node_client: v.node_client.trim(),
    };
    const doProvision = creating && provisionAvailable && canProvision(features, req.node_client) && provision;
    // Nguy hiểm: tự tạo client Keycloak khi tạo server, hoặc đổi node_client/env khi sửa. CA vẫn quyết định.
    // host_allow hiệu lực khác rỗng (0.7.0): gắn node_client có sẵn khi tạo, hoặc đổi hostname của server có node_client, cũng nguy hiểm.
    const hostAllowOn = hostAllowActive(features);
    const dangerousOp = creating
      ? serverCreateIsDangerous({ node_client: req.node_client, provision_node_client: doProvision }, hostAllowOn)
      : serverUpdateIsDangerous(server, req, hostAllowOn);
    setBusy(true);
    try {
      const call = async (retry = false) => {
        if (server) {
          const r = await api.updateServer(server.id, req, { dangerous: dangerousOp || retry });
          return () => onClose(r.server, { removed: r.removed_accounts, revoked: r.revoked_certs, revokedHosts: r.revoked_host_certs });
        }
        const { node_client_secret, ...created } = await api.createServer(doProvision ? { ...req, provision_node_client: true } : req, {
          dangerous: dangerousOp,
        });
        return () => onClose(created, undefined, node_client_secret);
      };
      // Sửa server mà UI tưởng không nguy hiểm vẫn có thể bị CA đòi đăng nhập lại: thử lại bằng token nâng quyền, form giữ nguyên.
      const done = dangerousOp
        ? await dangerous.run(() => call())
        : server
          ? await runWithReauthOnDemand(dangerous.run, call)
          : await call();
      if (done === CANCELLED) {
        setBusy(false);
        return;
      }
      done();
    } catch (e) {
      setApiError(toShownError(e, describeApiError(e, 'clients')));
      setHostAllowHint(isHostAllowServerError(e));
      setBusy(false);
    }
  }
  // Nút "Đăng nhập lấy quyền" chạy lại đúng lần lưu vừa lỗi với giá trị form hiện tại.
  const submitRef = useRef(submit);
  submitRef.current = submit;

  return (
    <>
      <Modal title={creating ? 'Tạo server' : `Sửa server ${server.name}`} onClose={() => !busy && onClose(null)} wide>
        <form onSubmit={submit} noValidate>
          <div className="modal-body">
            <Field label="Tên (không đổi được sau khi tạo)" error={errors.name}>
              <input
                className={ctl(errors.name)}
                value={v.name}
                disabled={!creating}
                onChange={(e) => setName(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                required
              />
            </Field>
            <div className="row g-3 mb-3">
              <Field label="Hostname / IP" error={errors.hostname} className="col-sm-6 col-md-6">
                <input className={ctl(errors.hostname)} value={v.hostname} onChange={(e) => set('hostname', e.target.value)} spellCheck={false} required />
              </Field>
              <Field label="Cổng" error={errors.port} className="col-6 col-sm-3 col-md-3">
                <input className={ctl(errors.port)} value={v.port} onChange={(e) => set('port', e.target.value)} inputMode="numeric" />
              </Field>
              <Field label="Môi trường" className="col-6 col-sm-3 col-md-3">
                <select className="form-select" value={v.env} onChange={(e) => set('env', e.target.value as Env)}>
                  {ENVS.map((e) => (
                    <option key={e} value={e}>
                      {e}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <Field label="Địa chỉ kết nối (IP/DNS, tùy chọn)" error={errors.address} className="mb-1">
              <input
                className={ctl(errors.address)}
                value={v.address}
                onChange={(e) => set('address', e.target.value)}
                placeholder="Để trống = nối thẳng tới hostname"
                spellCheck={false}
                autoComplete="off"
              />
            </Field>
            <div className="form-hint mb-3">
              Nơi client thực sự nối tới, khi khác hostname (ví dụ IP nội bộ). Không kèm port. Đây không phải tên host trong host certificate: cert
              vẫn chỉ ký hostname, và đổi địa chỉ không thu hồi host certificate.
            </div>
            <Alert kind={ENV_INFO[v.env].sensitive ? 'warn' : 'info'}>
              <strong>{ENV_INFO[v.env].title}</strong>
              <ul className="mb-0 mt-1 ps-3">
                {ENV_INFO[v.env].rules.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
              <div className="small text-secondary mt-2">
                Môi trường là thuộc tính của từng server, lưu trong CA và chỉ đổi ở form này (hoặc <code>PUT /v1/admin/servers/{'{id}'}</code>); ngưỡng TTL
                và mức MFA đặt trong cấu hình CA (<code>policy</code>).
              </div>
            </Alert>
            {!creating && v.env !== server.env && <Alert kind="warn">{ENV_CHANGE_NOTE}</Alert>}
            {!creating && updateRevokesHostCerts(server, { hostname: v.hostname, node_client: v.node_client }) && (
              <Alert kind="warn">
                Đổi hostname hoặc node client của server này thu hồi ngay host certificate đã cấp cho hostname/client cũ (đưa vào KRL của Host
                CA). Node sẽ xin host certificate mới theo hostname/client mới.
              </Alert>
            )}
            <Field label="Mô tả" error={errors.description}>
              <textarea className={ctl(errors.description)} value={v.description} onChange={(e) => set('description', e.target.value)} rows={2} />
            </Field>
            {hostAllowActive(features) && (
              <div className="form-hint mb-3">
                host_allow đang bật: server có node client phải có hostname khớp một mẫu (hiện có {features?.host_allow?.length} mẫu; xem mục{' '}
                <Link to="/host-allow" onClick={() => onClose(null)}>
                  Host cert
                </Link>
                ), và không được trùng hostname với server khác có node client. Gắn node client có sẵn hoặc đổi hostname của server có node client cần đăng nhập lại gần đây.
              </div>
            )}
            <Field label="Node client (Keycloak client ID của sshtrust-node; cần để hiện lệnh cài đặt)" error={errors.node_client}>
              <input className={ctl(errors.node_client)} value={v.node_client} onChange={(e) => {
                  setClientEdited(true);
                  set('node_client', e.target.value);
                }} spellCheck={false} />
            </Field>
            {provisionAvailable && (
              <div className="mb-3">
                <Check disabled={!canProvision(features, v.node_client)} checked={provision && canProvision(features, v.node_client)} onChange={setProvision}>
                  Tự tạo client Keycloak cho node (xóa theo khi xóa server)
                </Check>
                {!canProvision(features, v.node_client) && <div className="form-hint">Nhập node client để bật tùy chọn này.</div>}
              </div>
            )}
            {creating && (
              <Field label="Account ban đầu (phân tách bằng dấu phẩy hoặc khoảng trắng; có thể thêm sau)" error={errors.accounts}>
                <input className={ctl(errors.accounts)} value={accountsText} onChange={(e) => setAccountsText(e.target.value)} spellCheck={false} />
              </Field>
            )}
            <ShownErrorBox error={apiError} onElevated={() => submitRef.current()} />
            {hostAllowHint && (
              <div className="form-hint mb-3">
                Danh sách hostname được phép cấp host certificate quản trị ở mục{' '}
                <Link to="/host-allow" onClick={() => onClose(null)}>
                  Host cert
                </Link>
                .
              </div>
            )}
          </div>
          <div className="modal-footer">
            <button type="button" className="btn" disabled={busy} onClick={() => onClose(null)}>
              Hủy
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Đang lưu…' : creating ? 'Tạo server' : 'Lưu'}
            </button>
          </div>
        </form>
      </Modal>
      {dangerous.dialog}
    </>
  );
}
