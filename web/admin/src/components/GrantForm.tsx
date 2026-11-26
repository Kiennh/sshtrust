import { useMemo, useState, type FormEvent } from 'react';
import { errorMessage } from '../api/client';
import type { Server, SubjectType } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { isoToLocalInput, localInputToISO } from '../lib/auditFilter';
import { useAsync } from '../lib/useAsync';
import { grantWarnings, validateSubject } from '../lib/validate';
import { Alert, ErrorBox, Modal } from './ui';

export interface GrantDraft {
  serverId?: string;
  account?: string;
  subjectType?: SubjectType;
  subject?: string;
}

interface Props {
  servers: Server[];
  draft?: GrantDraft;
  onClose: (created: boolean) => void;
}

export function GrantForm({ servers, draft, onClose }: Props) {
  const { api } = useAuth();
  const users = useAsync(() => api.listUsers(), [api]);
  const [serverId, setServerId] = useState(draft?.serverId ?? '');
  const [account, setAccount] = useState(draft?.account ?? '');
  const [subjectType, setSubjectType] = useState<SubjectType>(draft?.subjectType ?? 'user');
  const [subject, setSubject] = useState(draft?.subject ?? '');
  const [expires, setExpires] = useState('');
  const [reason, setReason] = useState('');
  const [ack, setAck] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [apiError, setApiError] = useState<string | undefined>();

  const server = useMemo(() => servers.find((s) => s.id === serverId), [servers, serverId]);
  const warnings = grantWarnings(server, account);
  const sensitive = warnings.length > 0;

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const errs: Record<string, string> = {};
    if (!server) errs.server = 'Chọn server.';
    if (!account || !server?.accounts.includes(account)) errs.account = 'Chọn account của server.';
    const subjectMsg = validateSubject(subjectType, subject.trim());
    if (subjectMsg) errs.subject = subjectMsg;
    const expISO = localInputToISO(expires);
    if (expires && !expISO) errs.expires = 'Thời gian không hợp lệ.';
    else if (expISO && Date.parse(expISO) <= Date.now()) errs.expires = 'Hạn phải ở tương lai.';
    if (reason.length > 500) errs.reason = 'Tối đa 500 ký tự.';
    if (sensitive && !ack) errs.ack = 'Cần xác nhận đã hiểu rủi ro.';
    setErrors(errs);
    if (Object.keys(errs).length || !server) return;
    setBusy(true);
    setApiError(undefined);
    try {
      await api.createGrant({
        server_id: server.id,
        account,
        subject_type: subjectType,
        subject: subject.trim(),
        ...(expISO ? { expires_at: expISO } : {}),
        ...(reason.trim() ? { reason: reason.trim() } : {}),
      });
      onClose(true);
    } catch (e) {
      setApiError(errorMessage(e));
      setBusy(false);
    }
  }

  return (
    <Modal title="Thêm quyền" onClose={() => !busy && onClose(false)} wide>
      <form onSubmit={submit} noValidate>
        <div className="row">
          <label className="field grow">
            <span>Server</span>
            <select
              value={serverId}
              onChange={(e) => {
                setServerId(e.target.value);
                setAccount('');
              }}
            >
              <option value="">- chọn server -</option>
              {servers.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.env})
                </option>
              ))}
            </select>
            {errors.server && <small className="field-error">{errors.server}</small>}
          </label>
          <label className="field">
            <span>Account</span>
            <select value={account} onChange={(e) => setAccount(e.target.value)} disabled={!server}>
              <option value="">- chọn -</option>
              {server?.accounts.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
            {errors.account && <small className="field-error">{errors.account}</small>}
          </label>
        </div>
        {server && server.accounts.length === 0 && (
          <Alert kind="warn">Server này chưa có account. Thêm account ở trang chi tiết server trước.</Alert>
        )}
        <div className="row">
          <fieldset className="field">
            <legend>Loại chủ thể</legend>
            <label className="inline">
              <input type="radio" checked={subjectType === 'user'} onChange={() => setSubjectType('user')} /> Người dùng
            </label>
            <label className="inline">
              <input type="radio" checked={subjectType === 'group'} onChange={() => setSubjectType('group')} /> Nhóm (role Keycloak)
            </label>
          </fieldset>
          <label className="field grow">
            <span>{subjectType === 'user' ? 'Username' : 'Tên role/nhóm (vd. dev-team)'}</span>
            <input
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              list={subjectType === 'user' ? 'known-users' : undefined}
              spellCheck={false}
              autoComplete="off"
            />
            {subjectType === 'user' && (
              <datalist id="known-users">
                {users.data?.map((u) => (
                  <option key={u.sub} value={u.username} />
                ))}
              </datalist>
            )}
            {errors.subject && <small className="field-error">{errors.subject}</small>}
          </label>
        </div>
        <div className="row">
          <label className="field">
            <span>Hạn (tùy chọn)</span>
            <input type="datetime-local" value={expires} min={isoToLocalInput(new Date().toISOString())} onChange={(e) => setExpires(e.target.value)} />
            {errors.expires && <small className="field-error">{errors.expires}</small>}
          </label>
          <label className="field grow">
            <span>Lý do (tùy chọn, tối đa 500 ký tự)</span>
            <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />
            {errors.reason && <small className="field-error">{errors.reason}</small>}
          </label>
        </div>
        {warnings.map((w) => (
          <div key={w.kind} className="alert alert-warn strong" role="alert">
            <div>
              <strong>Cảnh báo:</strong> {w.text}
            </div>
          </div>
        ))}
        {sensitive && (
          <label className="inline">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> Tôi hiểu đây là quyền nhạy cảm và
            chịu trách nhiệm cấp quyền này.
            {errors.ack && <small className="field-error"> {errors.ack}</small>}
          </label>
        )}
        <ErrorBox message={apiError} />
        <div className="modal-actions">
          <button type="button" className="btn" disabled={busy} onClick={() => onClose(false)}>
            Hủy
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Đang cấp…' : 'Cấp quyền'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
