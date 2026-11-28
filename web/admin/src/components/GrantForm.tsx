import { useMemo, useRef, useState, type FormEvent } from 'react';
import { describeGrantError, toShownError, type ShownError } from '../lib/apiErrors';
import { CANCELLED, useDangerous } from '../lib/useDangerous';
import type { Server, SubjectType, TargetType } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { useFeatures } from '../auth/useFeatures';
import { isoToLocalInput, localInputToISO } from '../lib/auditFilter';
import { resolveSubject } from '../lib/directorySearch';
import { useAsync } from '../lib/useAsync';
import { deviceSelectionError } from '../lib/devicePicker';
import { validateSubject } from '../lib/validate';
import {
  TARGET_LABELS,
  accountError,
  everyoneError,
  formWarnings,
  groupAccountHints,
  needsAck,
  targetRequestFields,
  targetSelectionError,
} from '../lib/grantTarget';
import { subjectHint } from '../lib/grantSubject';
import { DevicePicker } from './DevicePicker';
import { UserPicker } from './UserPicker';
import { ShownErrorBox } from './ElevateAction';
import { Alert, Check, Field, Modal, ctl } from './ui';

export interface GrantDraft {
  targetType?: TargetType;
  serverId?: string;
  groupId?: string;
  tag?: string;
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
  const dangerous = useDangerous('grant');
  const users = useAsync(() => api.listUsers(), [api]);
  const [targetType, setTargetType] = useState<TargetType>(draft?.targetType ?? 'server');
  const [serverId, setServerId] = useState(draft?.serverId ?? '');
  const [groupId, setGroupId] = useState(draft?.groupId ?? '');
  const [tag, setTag] = useState(draft?.tag ?? '');
  // Nhóm và tag chỉ tải khi chọn loại mục tiêu tương ứng (CA cũ chưa có endpoint thì chỉ lỗi ở đúng nhánh đó).
  const wantGroups = useRef(draft?.targetType === 'server_group');
  const wantTags = useRef(draft?.targetType === 'tag');
  if (targetType === 'server_group') wantGroups.current = true;
  if (targetType === 'tag') wantTags.current = true;
  const groups = useAsync(() => (wantGroups.current ? api.listServerGroups() : Promise.resolve(undefined)), [api, wantGroups.current]);
  const tags = useAsync(() => (wantTags.current ? api.listTags() : Promise.resolve(undefined)), [api, wantTags.current]);
  const [account, setAccount] = useState(draft?.account ?? '');
  const [subjectType, setSubjectType] = useState<SubjectType>(draft?.subjectType ?? 'user');
  // `subject`: ô nhập tự do (nhóm, hoặc người dùng khi CA chưa bật thư mục). `picked`: người dùng đã chọn từ
  // thư mục Keycloak; prefill từ draft (nút "Cấp" trong ma trận) coi như đã chọn, server vẫn kiểm tra lại.
  const [subject, setSubject] = useState(draft?.subject ?? '');
  const [picked, setPicked] = useState(draft?.subjectType !== 'group' && draft?.subjectType !== 'role' && draft?.subjectType !== 'device' ? (draft?.subject ?? '') : '');
  // Thiết bị đã chọn (ID 32 hex); prefill từ cột thiết bị của ma trận.
  const [deviceId, setDeviceId] = useState(draft?.subjectType === 'device' ? (draft.subject ?? '') : '');
  // Danh sách thiết bị chỉ tải khi cần (chọn loại "Thiết bị" lần đầu), không tải lại khi đổi qua lại giữa các loại.
  const wantDevices = useRef(draft?.subjectType === 'device');
  if (subjectType === 'device') wantDevices.current = true;
  const devices = useAsync(() => (wantDevices.current ? api.listDevices({}) : Promise.resolve(undefined)), [api, wantDevices.current]);
  const { features } = useFeatures();
  const directory = features?.user_directory === true;
  const [expires, setExpires] = useState('');
  const [reason, setReason] = useState('');
  const [ack, setAck] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [apiError, setApiError] = useState<ShownError | undefined>();

  const server = useMemo(() => servers.find((s) => s.id === serverId), [servers, serverId]);
  const group = useMemo(() => groups.data?.find((g) => g.id === groupId), [groups.data, groupId]);
  const warnings = formWarnings(targetType, server, account, subjectType);
  const sensitive = needsAck(warnings);
  const accountHints = useMemo(() => groupAccountHints(group, servers), [group, servers]);

  async function submit(ev?: FormEvent) {
    ev?.preventDefault();
    const errs: Record<string, string> = {};
    const targetMsg = targetSelectionError({ type: targetType, serverId, groupId, tag });
    if (targetMsg) errs.server = targetMsg;
    const accMsg = accountError(targetType, account, server?.accounts);
    if (accMsg) errs.account = accMsg;
    if (subjectType === 'everyone') {
      const ev = everyoneError(targetType, account, server?.env);
      if (ev) errs.subject = ev;
    }
    const resolved =
      subjectType === 'everyone' ? { subject: 'everyone', pickError: undefined } : subjectType === 'device' ? { subject: deviceId, pickError: undefined } : resolveSubject({ directory, type: subjectType, picked, free: subject });
    const subjectMsg =
      subjectType === 'everyone'
        ? null
        : subjectType === 'device'
        ? deviceId === ''
          ? deviceSelectionError(deviceId, devices.data)
          : (validateSubject('device', deviceId) ?? deviceSelectionError(deviceId, devices.data))
        : (resolved.pickError ?? validateSubject(subjectType, resolved.subject));
    if (subjectMsg && !errs.subject) errs.subject = subjectMsg;
    const expISO = localInputToISO(expires);
    if (expires && !expISO) errs.expires = 'Thời gian không hợp lệ.';
    else if (expISO && Date.parse(expISO) <= Date.now()) errs.expires = 'Hạn phải ở tương lai.';
    if (reason.length > 500) errs.reason = 'Tối đa 500 ký tự.';
    if (sensitive && !ack) errs.ack = 'Cần xác nhận đã hiểu rủi ro.';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setApiError(undefined);
    // Mọi grant đều là thao tác nguy hiểm: token nâng quyền/đăng nhập gần đây (CA vẫn quyết định); form được giữ nguyên.
    setBusy(true);
    try {
      const r = await dangerous.run(() =>
        api.createGrant({
          ...targetRequestFields({ type: targetType, serverId, groupId, tag }),
          account,
          subject_type: subjectType,
          subject: resolved.subject,
          ...(expISO ? { expires_at: expISO } : {}),
          ...(reason.trim() ? { reason: reason.trim() } : {}),
        }),
      );
      if (r === CANCELLED) {
        setBusy(false);
        return;
      }
      onClose(true);
    } catch (e) {
      // Khi thư mục bật, CA tra Keycloak để kiểm tra username: 403 keycloak_forbidden thiếu view-users.
      // Chủ thể thiết bị: device_not_found / device_revoked / trùng được diễn giải riêng.
      setApiError(toShownError(e, describeGrantError(e, subjectType)));
      setBusy(false);
    }
  }
  // Nút "Đăng nhập lấy quyền" chạy lại đúng lần cấp quyền vừa lỗi với giá trị form hiện tại.
  const submitRef = useRef(submit);
  submitRef.current = submit;

  return (
    <>
      <Modal title="Thêm quyền" onClose={() => !busy && onClose(false)} wide>
        <form onSubmit={submit} noValidate>
          <div className="modal-body">
            <fieldset className="mb-3">
              <legend className="form-label float-none">Mục tiêu</legend>
              {(['server', 'server_group', 'tag'] as const).map((t) => (
                <Check
                  key={t}
                  type="radio"
                  inline
                  checked={targetType === t}
                  onChange={() => {
                    setTargetType(t);
                    setErrors((e) => ({ ...e, server: '', account: '' }));
                  }}
                >
                  {t === 'server' ? 'Một server' : t === 'server_group' ? 'Nhóm server' : 'Tag'}
                </Check>
              ))}
            </fieldset>
            <div className="row g-3 mb-3">
              {targetType === 'server' && (
                <Field label="Server" error={errors.server} className="col-sm-8">
                  <select
                    className={ctl(errors.server, 'form-select')}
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
                </Field>
              )}
              {targetType === 'server_group' && (
                <Field label="Nhóm server" error={errors.server} className="col-sm-8">
                  <select className={ctl(errors.server, 'form-select')} value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                    <option value="">{groups.loading && !groups.data ? 'Đang tải…' : '- chọn nhóm -'}</option>
                    {groups.data?.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name} ({g.servers.length} server)
                      </option>
                    ))}
                  </select>
                  {groups.error && <div className="text-danger small">{groups.error}</div>}
                  {groups.data?.length === 0 && <div className="form-hint text-secondary small mt-1">Chưa có nhóm server nào; tạo ở trang "Nhóm server".</div>}
                </Field>
              )}
              {targetType === 'tag' && (
                <Field label="Tag" error={errors.server} className="col-sm-8">
                  <input
                    className={ctl(errors.server)}
                    value={tag}
                    onChange={(e) => setTag(e.target.value.trim())}
                    list="known-tags"
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="vd. web"
                  />
                  <datalist id="known-tags">
                    {tags.data?.map((t) => (
                      <option key={t.tag} value={t.tag} />
                    ))}
                  </datalist>
                  <div className="form-hint text-secondary small mt-1">
                    Chữ thường/số/gạch ngang, so khớp chính xác. Tag chưa gắn cho server nào vẫn tạo được (có hiệu lực khi gắn).
                  </div>
                </Field>
              )}
              <Field label="Account" error={errors.account} className="col-sm-4">
                {targetType === 'server' ? (
                  <select className={ctl(errors.account, 'form-select')} value={account} onChange={(e) => setAccount(e.target.value)} disabled={!server}>
                    <option value="">- chọn -</option>
                    {server?.accounts.map((a) => (
                      <option key={a} value={a}>
                        {a}
                      </option>
                    ))}
                  </select>
                ) : (
                  <>
                    <input
                      className={ctl(errors.account)}
                      value={account}
                      onChange={(e) => setAccount(e.target.value.trim())}
                      list="group-accounts"
                      spellCheck={false}
                      autoComplete="off"
                      placeholder="vd. deploy"
                    />
                    <datalist id="group-accounts">
                      {accountHints.map((a) => (
                        <option key={a} value={a} />
                      ))}
                    </datalist>
                  </>
                )}
              </Field>
            </div>
            {targetType !== 'server' && (
              <p className="text-secondary small">
                {TARGET_LABELS[targetType]}: quyền phủ mọi server thuộc mục tiêu <strong>có account này</strong>; server không có account thì không được gì
                (không lỗi). Tính lúc xin chứng chỉ.
              </p>
            )}
            {targetType === 'server' && server && server.accounts.length === 0 && (
              <Alert kind="warn">Server này chưa có account. Thêm account ở trang chi tiết server trước.</Alert>
            )}
            <div className="row g-3 mb-3">
              <fieldset className="col-sm-5 mb-3">
                <legend className="form-label float-none">Loại chủ thể</legend>
                <Check type="radio" checked={subjectType === 'user'} onChange={() => setSubjectType('user')}>
                  Người dùng
                </Check>
                <Check type="radio" checked={subjectType === 'group'} onChange={() => setSubjectType('group')}>
                  Nhóm (group Keycloak)
                </Check>
                <Check type="radio" checked={subjectType === 'role'} onChange={() => setSubjectType('role')}>
                  Role (realm role Keycloak)
                </Check>
                <Check type="radio" checked={subjectType === 'device'} onChange={() => setSubjectType('device')}>
                  Thiết bị
                </Check>
                <Check type="radio" checked={subjectType === 'everyone'} onChange={() => setSubjectType('everyone')}>
                  Mọi người dùng
                </Check>
              </fieldset>
              {subjectType === 'everyone' ? (
                <div className="col-sm-7">
                  <div className="form-label">Chủ thể</div>
                  <div>Mọi người dùng đã xác thực (không gồm service account).</div>
                  {errors.subject && <div className="text-danger small mt-1">{errors.subject}</div>}
                </div>
              ) : subjectType === 'device' ? (
                <div className="col-sm-7">
                  <DevicePicker
                    label="Thiết bị (chỉ thiết bị này dùng được quyền)"
                    devices={devices.data}
                    loading={devices.loading && !devices.data}
                    loadError={devices.error}
                    value={deviceId}
                    onChange={(id) => {
                      setDeviceId(id);
                      if (id) setErrors((e) => ({ ...e, subject: '' }));
                    }}
                    error={errors.subject}
                  />
                </div>
              ) : directory && subjectType === 'user' ? (
                <div className="col-sm-7">
                  <UserPicker
                    label="Người dùng (chọn từ Keycloak)"
                    value={picked}
                    onChange={(u) => {
                      setPicked(u);
                      if (u) setErrors((e) => ({ ...e, subject: '' }));
                    }}
                    error={errors.subject}
                  />
                </div>
              ) : (
                <Field
                  label={subjectType === 'user' ? 'Username' : subjectType === 'group' ? 'Tên nhóm (vd. dev-team)' : 'Tên realm role (vd. ssh-ops)'}
                  error={errors.subject}
                  className="col-sm-7"
                >
                  <input
                    className={ctl(errors.subject)}
                    value={subject}
                    onChange={(e) => {
                      setSubject(e.target.value);
                      // Nếu thư mục bật sau khi đã gõ tay, không giữ lại giá trị prefill cũ như thể đã chọn.
                      if (subjectType === 'user') setPicked('');
                    }}
                    list={subjectType === 'user' ? 'known-users' : undefined}
                    spellCheck={false}
                    autoComplete="off"
                  />
                  {subjectHint(subjectType) && <div className="form-hint text-secondary small mt-1">{subjectHint(subjectType)}</div>}
                  {subjectType === 'user' && (
                    <datalist id="known-users">
                      {users.data?.map((u) => (
                        <option key={u.sub} value={u.username} />
                      ))}
                    </datalist>
                  )}
                </Field>
              )}
            </div>
            <div className="row g-3 mb-3">
              <Field label="Hạn (tùy chọn)" error={errors.expires} className="col-sm-5">
                <input
                  type="datetime-local"
                  className={ctl(errors.expires)}
                  value={expires}
                  min={isoToLocalInput(new Date().toISOString())}
                  onChange={(e) => setExpires(e.target.value)}
                />
              </Field>
              <Field label="Lý do (tùy chọn, tối đa 500 ký tự)" error={errors.reason} className="col-sm-7">
                <input className={ctl(errors.reason)} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />
              </Field>
            </div>
            {warnings.map((w) => (
              <Alert key={w.kind} kind="warn" strong>
                <strong>Cảnh báo:</strong> {w.text}
              </Alert>
            ))}
            {sensitive && (
              <div className="mb-3">
                <Check checked={ack} onChange={setAck}>
                  Tôi hiểu đây là quyền nhạy cảm và chịu trách nhiệm cấp quyền này.
                </Check>
                {errors.ack && <div className="text-danger small">{errors.ack}</div>}
              </div>
            )}
            <ShownErrorBox error={apiError} onElevated={() => submitRef.current()} />
          </div>
          <div className="modal-footer">
            <button type="button" className="btn" disabled={busy} onClick={() => onClose(false)}>
              Hủy
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Đang cấp…' : 'Cấp quyền'}
            </button>
          </div>
        </form>
      </Modal>
      {dangerous.dialog}
    </>
  );
}
