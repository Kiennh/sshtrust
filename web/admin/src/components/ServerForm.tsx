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
import { ENVS, envChangeNote, envInfo } from '../lib/envInfo';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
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
  const { t } = useTranslation();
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
      <Modal title={creating ? t('components.createServer') : t('components.editServer', { name: server.name })} onClose={() => !busy && onClose(null)} wide>
        <form onSubmit={submit} noValidate>
          <div className="modal-body">
            <Field label={t('serverForm.nameLabel')} error={errors.name}>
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
              <Field label={t('serverForm.hostnameLabel')} error={errors.hostname} className="col-sm-6 col-md-6">
                <input className={ctl(errors.hostname)} value={v.hostname} onChange={(e) => set('hostname', e.target.value)} spellCheck={false} required />
              </Field>
              <Field label={t('serverForm.portLabel')} error={errors.port} className="col-6 col-sm-3 col-md-3">
                <input className={ctl(errors.port)} value={v.port} onChange={(e) => set('port', e.target.value)} inputMode="numeric" />
              </Field>
              <Field label={t('serverForm.envLabel')} className="col-6 col-sm-3 col-md-3">
                <select className="form-select" value={v.env} onChange={(e) => set('env', e.target.value as Env)}>
                  {ENVS.map((e) => (
                    <option key={e} value={e}>
                      {e}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <Field label={t('serverForm.addressLabel')} error={errors.address} className="mb-1">
              <input
                className={ctl(errors.address)}
                value={v.address}
                onChange={(e) => set('address', e.target.value)}
                placeholder={t('serverForm.addressPlaceholder')}
                spellCheck={false}
                autoComplete="off"
              />
            </Field>
            <div className="form-hint mb-3">
              {t('serverForm.addressHint')}
            </div>
            <Alert kind={envInfo(v.env).sensitive ? 'warn' : 'info'}>
              <strong>{envInfo(v.env).title}</strong>
              <ul className="mb-0 mt-1 ps-3">
                {envInfo(v.env).rules.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
              <div className="small text-secondary mt-2">
                <SafeTrans i18nKey="serverForm.envNote" components={{ code: <code /> }} />
              </div>
            </Alert>
            {!creating && v.env !== server.env && <Alert kind="warn">{envChangeNote()}</Alert>}
            {!creating && updateRevokesHostCerts(server, { hostname: v.hostname, node_client: v.node_client }) && (
              <Alert kind="warn">
                {t('serverForm.hostnameRevoke')}
              </Alert>
            )}
            <Field label={t('serverForm.descriptionLabel')} error={errors.description}>
              <textarea className={ctl(errors.description)} value={v.description} onChange={(e) => set('description', e.target.value)} rows={2} />
            </Field>
            {hostAllowActive(features) && (
              <div className="form-hint mb-3">
                <SafeTrans
                  i18nKey="serverForm.hostAllowOn"
                  values={{ n: features?.host_allow?.length ?? 0 }}
                  components={{ link: <Link to="/host-allow" onClick={() => onClose(null)} /> }}
                />
              </div>
            )}
            <Field label={t('serverForm.nodeClientLabel')} error={errors.node_client}>
              <input className={ctl(errors.node_client)} value={v.node_client} onChange={(e) => {
                  setClientEdited(true);
                  set('node_client', e.target.value);
                }} spellCheck={false} />
            </Field>
            {provisionAvailable && (
              <div className="mb-3">
                <Check disabled={!canProvision(features, v.node_client)} checked={provision && canProvision(features, v.node_client)} onChange={setProvision}>
                  {t('serverForm.provisionCheck')}
                </Check>
                {!canProvision(features, v.node_client) && <div className="form-hint">{t('serverForm.nodeClientHint')}</div>}
              </div>
            )}
            {creating && (
              <Field label={t('serverForm.accountsLabel')} error={errors.accounts}>
                <input className={ctl(errors.accounts)} value={accountsText} onChange={(e) => setAccountsText(e.target.value)} spellCheck={false} />
              </Field>
            )}
            <ShownErrorBox error={apiError} onElevated={() => submitRef.current()} />
            {hostAllowHint && (
              <div className="form-hint mb-3">
                <SafeTrans i18nKey="serverForm.hostAllowHint" components={{ link: <Link to="/host-allow" onClick={() => onClose(null)} /> }} />
              </div>
            )}
          </div>
          <div className="modal-footer">
            <button type="button" className="btn" disabled={busy} onClick={() => onClose(null)}>
                            {t('portal.cancel')}
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? t('serverForm.saving') : creating ? t('components.createServer') : t('components.save')}
            </button>
          </div>
        </form>
      </Modal>
      {dangerous.dialog}
    </>
  );
}
