import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useAuth } from '../auth/AuthProvider';
import type { WorkloadAccess, WorkloadKind, WorkloadTargetType } from '../api/types';
import {
  buildAccessRequest,
  buildCreateRequest,
  buildNarrowing,
  initialNarrowInput,
  noteProblem,
  TTL_DEFAULT_SECONDS,
  TTL_MAX_SECONDS,
  TTL_MIN_SECONDS,
  type AccessField,
  type CreateField,
  type NarrowInput,
  type NarrowError,
  type NoteProblem,
} from '../lib/workloads';
import { ConfirmDialog } from './ConfirmDialog';
import { Alert, ctl, Field } from './ui';
import { RiskSummary, targetText } from './WorkloadParts';

/** Thông điệp cho mã lỗi kiểm tra định dạng (khóa `workloads.problem.<mã>`). */
function problemText(t: (key: never) => string, problem: string): string {
  return t(`workloads.problem.${problem}` as never);
}

const noteMessage = (t: (key: never) => string, p: NoteProblem): string => t(`workloads.note.${p}` as never);

// ---------- đăng ký workload trước ----------

export function CreateWorkloadDialog({ onClose }: { onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [form, setForm] = useState({ name: '', kind: 'ci' as WorkloadKind, issuer: '', subject: '', owner: '', description: '', claimLines: '', cidrs: '' });
  const { request, errors } = buildCreateRequest(form);
  const errOf = (field: CreateField) => {
    const e = errors.find((x) => x.field === field);
    return e ? problemText(t as never, e.problem) : undefined;
  };
  const set = (k: keyof typeof form) => (v: string) => setForm((f) => ({ ...f, [k]: v }));

  return (
    <ConfirmDialog
      title={t('workloads.create.title')}
      confirmLabel={t('workloads.create.confirm')}
      reauth="workload-create"
      confirmDisabled={!request}
      run={async () => {
        if (!request) return null;
        await api.createWorkload(request);
        return t('workloads.create.done');
      }}
      onClose={onClose}
    >
      <p className="text-secondary small">{t('workloads.create.intro')}</p>
      <div className="row g-2">
        <Field label={t('workloads.create.name')} className="col-md-6" error={errOf('name')}>
          <input className={ctl(errOf('name'))} value={form.name} onChange={(e) => set('name')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.create.kind')} className="col-md-6">
          <select className="form-select" value={form.kind} onChange={(e) => setForm((f) => ({ ...f, kind: e.target.value as WorkloadKind }))}>
            <option value="ci">{t('workloads.kind.ci')}</option>
            <option value="agent">{t('workloads.kind.agent')}</option>
          </select>
        </Field>
        <Field label={t('workloads.create.issuer')} className="col-md-6" error={errOf('issuer')}>
          <input className={ctl(errOf('issuer'))} value={form.issuer} onChange={(e) => set('issuer')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.create.subject')} className="col-md-6" error={errOf('subject')}>
          <input className={ctl(errOf('subject'))} value={form.subject} onChange={(e) => set('subject')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.create.claims')} className="col-12" error={errOf('claims')}>
          <textarea className={ctl(errOf('claims'))} rows={3} value={form.claimLines} onChange={(e) => set('claimLines')(e.target.value)} spellCheck={false} />
          <span className="form-hint">{t('workloads.create.claimsHint')}</span>
        </Field>
        <Field label={t('workloads.create.owner')} className="col-md-6" error={errOf('owner')}>
          <input className={ctl(errOf('owner'))} value={form.owner} onChange={(e) => set('owner')(e.target.value)} autoComplete="off" />
        </Field>
        <Field label={t('workloads.create.cidrs')} className="col-md-6" error={errOf('cidrs')}>
          <input className={ctl(errOf('cidrs'))} value={form.cidrs} onChange={(e) => set('cidrs')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.create.description')} className="col-12" error={errOf('description')}>
          <input className={ctl(errOf('description'))} value={form.description} onChange={(e) => set('description')(e.target.value)} autoComplete="off" />
        </Field>
      </div>
    </ConfirmDialog>
  );
}

// ---------- thêm mục quyền (pending) ----------

export function AddAccessDialog({ workloadId, onClose }: { workloadId: string; onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [form, setForm] = useState({
    name: '',
    targetType: 'server' as WorkloadTargetType,
    target: '',
    account: '',
    profile: '',
    profileVersion: '',
    ttl: String(TTL_DEFAULT_SECONDS),
    cidrs: '',
    expiresIn: '',
    reason: '',
  });
  const { request, errors } = buildAccessRequest(form);
  const errOf = (field: AccessField) => {
    const e = errors.find((x) => x.field === field);
    return e ? problemText(t as never, e.problem) : undefined;
  };
  const set = (k: keyof typeof form) => (v: string) => setForm((f) => ({ ...f, [k]: v }));

  return (
    <ConfirmDialog
      title={t('workloads.access.addTitle')}
      confirmLabel={t('workloads.access.addConfirm')}
      reauth="workload-access-create"
      confirmDisabled={!request}
      run={async () => {
        if (!request) return null;
        await api.addWorkloadAccess(workloadId, request);
        return t('workloads.access.added');
      }}
      onClose={onClose}
    >
      <p className="text-secondary small">{t('workloads.access.addIntro')}</p>
      <div className="row g-2">
        <Field label={t('workloads.access.name')} className="col-md-6" error={errOf('name')}>
          <input className={ctl(errOf('name'))} value={form.name} onChange={(e) => set('name')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.access.targetType')} className="col-md-6">
          <select className="form-select" value={form.targetType} onChange={(e) => setForm((f) => ({ ...f, targetType: e.target.value as WorkloadTargetType }))}>
            <option value="server">{t('workloads.targetType.server')}</option>
            <option value="server_group">{t('workloads.targetType.server_group')}</option>
            <option value="tag">{t('workloads.targetType.tag')}</option>
          </select>
        </Field>
        <Field label={t('workloads.access.target')} className="col-12" error={errOf('target')}>
          <input className={ctl(errOf('target'))} value={form.target} onChange={(e) => set('target')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.access.account')} className="col-md-6" error={errOf('account')}>
          <input className={ctl(errOf('account'))} value={form.account} onChange={(e) => set('account')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.access.ttl')} className="col-md-6" error={errOf('ttl')}>
          <input className={ctl(errOf('ttl'))} type="number" min={TTL_MIN_SECONDS} max={TTL_MAX_SECONDS} value={form.ttl} onChange={(e) => set('ttl')(e.target.value)} />
        </Field>
        <Field label={t('workloads.access.profile')} className="col-md-6" error={errOf('profile')}>
          <input className={ctl(errOf('profile'))} value={form.profile} onChange={(e) => set('profile')(e.target.value)} spellCheck={false} autoComplete="off" />
          <span className="form-hint">{t('workloads.access.profileHint')}</span>
        </Field>
        <Field label={t('workloads.access.profileVersion')} className="col-md-6" error={errOf('profileVersion')}>
          <input className={ctl(errOf('profileVersion'))} type="number" min={0} value={form.profileVersion} onChange={(e) => set('profileVersion')(e.target.value)} />
        </Field>
        <Field label={t('workloads.access.cidrs')} className="col-md-6" error={errOf('cidrs')}>
          <input className={ctl(errOf('cidrs'))} value={form.cidrs} onChange={(e) => set('cidrs')(e.target.value)} spellCheck={false} autoComplete="off" />
        </Field>
        <Field label={t('workloads.access.expiresIn')} className="col-md-6" error={errOf('expiresIn')}>
          <input className={ctl(errOf('expiresIn'))} type="number" min={0} value={form.expiresIn} onChange={(e) => set('expiresIn')(e.target.value)} />
          <span className="form-hint">{t('workloads.access.expiresInHint')}</span>
        </Field>
        <Field label={t('workloads.access.reason')} className="col-12" error={errOf('reason')}>
          <input className={ctl(errOf('reason'))} value={form.reason} onChange={(e) => set('reason')(e.target.value)} autoComplete="off" />
          <span className="form-hint">{t('workloads.access.reasonHint')}</span>
        </Field>
      </div>
    </ConfirmDialog>
  );
}

// ---------- duyệt (có thu hẹp) ----------

const NARROW_KEY: Record<NarrowError, string> = {
  ttlRange: 'workloads.narrow.ttlRange',
  ttlWiden: 'workloads.narrow.ttlWiden',
  expiresInvalid: 'workloads.narrow.expiresInvalid',
  expiresWiden: 'workloads.narrow.expiresWiden',
  expiresCleared: 'workloads.narrow.expiresCleared',
  cidrCleared: 'workloads.narrow.cidrCleared',
  cidrInvalid: 'workloads.narrow.cidrInvalid',
};

/**
 * Hộp duyệt một mục quyền: nội dung admin đã xem (digest) gửi lại nguyên; chỉ thu hẹp; ghi chú bắt buộc với mục nhạy
 * cảm; tóm tắt rủi ro ngay trước nút. Không có nút/đường nào duyệt thay người: chỉ bấm trong hộp này.
 */
export function ApproveAccessDialog({ workloadId, access, onClose }: { workloadId: string; access: WorkloadAccess; onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [form, setForm] = useState<NarrowInput>(() => initialNarrowInput(access));
  const [note, setNote] = useState('');
  const narrowed = buildNarrowing(access, form);
  const np = noteProblem(note, access.sensitive);
  const noteError = np && (note.trim() !== '' || access.sensitive) ? noteMessage(t as never, np) : undefined;
  const canSubmit = !!access.digest && narrowed.errors.length === 0 && np === null;
  const effectiveTtl = narrowed.narrow.ttl_seconds ?? access.ttl_seconds;
  const set = (k: keyof NarrowInput) => (v: string) => setForm((f) => ({ ...f, [k]: v }));
  const isGroupOrTag = access.target_type !== 'server';

  return (
    <ConfirmDialog
      title={t('workloads.approve.title')}
      confirmLabel={t('workloads.approve.confirm')}
      danger={access.sensitive}
      reauth="workload-approve"
      confirmDisabled={!canSubmit}
      run={async () => {
        if (!access.digest) return null;
        const trimmedNote = note.trim();
        const hasNarrow = Object.keys(narrowed.narrow).length > 0;
        const r = await api.approveWorkloadAccess(workloadId, access.id, {
          digest: access.digest,
          ...(trimmedNote ? { note: trimmedNote } : {}),
          ...(hasNarrow ? { narrow: narrowed.narrow } : {}),
        });
        if (!r.approved) return t('workloads.approve.recorded', { votes: r.votes, required: r.required });
        return r.workload_activated ? t('workloads.approve.activated') : t('workloads.approve.approved');
      }}
      onClose={onClose}
    >
      <div className="mb-3">
        <div className="text-secondary small mb-1">{t('workloads.approve.targetLabel')}</div>
        <div>
          <code>{targetText(access)}</code> · <code>{access.account}</code>
        </div>
        <div className="small text-secondary mt-1">
          {t('workloads.approve.approvals', { votes: access.approvals?.length ?? 0, required: access.required_approvals })}
        </div>
      </div>

      <h3 className="h5">{t('workloads.approve.narrowTitle')}</h3>
      <p className="text-secondary small">{t('workloads.approve.narrowHint')}</p>
      <div className="row g-2">
        <Field label={t('workloads.approve.ttl')} className="col-md-4">
          <input className="form-control" type="number" min={TTL_MIN_SECONDS} max={access.ttl_seconds} value={form.ttl} onChange={(e) => set('ttl')(e.target.value)} />
        </Field>
        <Field label={t('workloads.approve.expiresAt')} className="col-md-4">
          <input className="form-control" type="datetime-local" value={form.expiresAt} onChange={(e) => set('expiresAt')(e.target.value)} />
        </Field>
        <Field label={t('workloads.approve.cidrs')} className="col-md-4">
          <input className="form-control" value={form.cidrs} onChange={(e) => set('cidrs')(e.target.value)} spellCheck={false} />
        </Field>
        {isGroupOrTag && (
          <Field label={t('workloads.approve.server')} className="col-12">
            <input className="form-control" value={form.server} onChange={(e) => set('server')(e.target.value)} spellCheck={false} />
            <span className="form-hint">{t('workloads.approve.serverHint')}</span>
          </Field>
        )}
      </div>
      {narrowed.errors.length > 0 && (
        <Alert kind="error">
          <ul className="mb-0 ps-3">
            {narrowed.errors.map((e) => (
              <li key={e}>{t(NARROW_KEY[e] as never)}</li>
            ))}
          </ul>
        </Alert>
      )}

      <Field label={t('workloads.approve.note')} error={noteError}>
        <input className={ctl(noteError)} value={note} onChange={(e) => setNote(e.target.value)} autoComplete="off" />
        <span className="form-hint">{access.sensitive ? t('workloads.approve.noteSensitive') : t('workloads.approve.noteOptional')}</span>
      </Field>

      {access.warnings && access.warnings.length > 0 && (
        <Alert kind="warn">
          <div className="fw-bold mb-1">{t('workloads.approve.caWarnings')}</div>
          <ul className="mb-0 ps-3">
            {access.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </Alert>
      )}

      <RiskSummary access={access} effectiveCidrs={narrowed.effectiveCidrs} ttl={effectiveTtl} />
    </ConfirmDialog>
  );
}

// ---------- từ chối ----------

export function RejectAccessDialog({ workloadId, access, onClose }: { workloadId: string; access: WorkloadAccess; onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [note, setNote] = useState('');
  const np = noteProblem(note, false);
  return (
    <ConfirmDialog
      title={t('workloads.reject.title')}
      confirmLabel={t('workloads.reject.confirm')}
      confirmDisabled={np !== null}
      run={async () => {
        await api.rejectWorkloadAccess(workloadId, access.id, note.trim() || undefined);
        return t('workloads.reject.done');
      }}
      onClose={onClose}
    >
      <p>{t('workloads.reject.intro')}</p>
      <Field label={t('workloads.reject.note')} error={np ? noteMessage(t as never, np) : undefined}>
        <input className={ctl(np ? noteMessage(t as never, np) : undefined)} value={note} onChange={(e) => setNote(e.target.value)} autoComplete="off" />
      </Field>
    </ConfirmDialog>
  );
}
