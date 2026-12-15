import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useAuth } from '../auth/AuthProvider';
import type { ExecProfile } from '../api/types';
import { buildExecRequest, draftRegexWarnings, execDraftFrom, nameProblem, type BroadRegexReason, type ExecDraft, type ExecProblem, type ParamDraft } from '../lib/workloads';
import { ConfirmDialog } from './ConfirmDialog';
import { Alert, ctl, Field } from './ui';

const EMPTY_DRAFT: ExecDraft = { description: '', shell: false, argv: '', pty: false, maxRuntime: '60', params: [] };

interface Props {
  /** Tên profile: có sẵn (tạo phiên bản mới) hoặc để nhập khi tạo profile mới. */
  name?: string;
  /** Bản khởi tạo: phiên bản mới nhất (để sửa từ bản cũ) hoặc rỗng khi tạo mới. */
  from?: ExecProfile;
  onClose: (done: boolean) => void;
}

type ProblemKey =
  | 'execProfiles.problem.argvEmpty'
  | 'execProfiles.problem.argvPlaceholder'
  | 'execProfiles.problem.paramName_required'
  | 'execProfiles.problem.paramName_duplicate'
  | 'execProfiles.problem.paramValue'
  | 'execProfiles.problem.maxRuntime'
  | 'execProfiles.problem.description';

/** Khóa thông điệp cho một lỗi nháp (khóa literal để t() kiểm tra kiểu). */
function problemKey(p: ExecProblem): { key: ProblemKey; name: string } {
  switch (p.kind) {
    case 'argvEmpty':
      return { key: 'execProfiles.problem.argvEmpty', name: '' };
    case 'argvPlaceholder':
      return { key: 'execProfiles.problem.argvPlaceholder', name: p.name };
    case 'paramName':
      return { key: p.problem === 'required' ? 'execProfiles.problem.paramName_required' : 'execProfiles.problem.paramName_duplicate', name: p.name };
    case 'paramValue':
      return { key: 'execProfiles.problem.paramValue', name: p.name };
    case 'maxRuntime':
      return { key: 'execProfiles.problem.maxRuntime', name: '' };
    case 'description':
      return { key: 'execProfiles.problem.description', name: '' };
  }
}

const REASON_KEY: Record<BroadRegexReason, string> = {
  matchAll: 'execProfiles.regex.matchAll',
  unbounded: 'execProfiles.regex.unbounded',
  unanchored: 'execProfiles.regex.unanchored',
};

/** Tạo phiên bản mới của profile lệnh (bất biến). Cảnh báo regex quá rộng hiển thị ngay khi nhập. */
export function ExecVersionDialog({ name: fixedName, from, onClose }: Props) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [name, setName] = useState(fixedName ?? from?.name ?? '');
  const [draft, setDraft] = useState<ExecDraft>(() => (from ? execDraftFrom(from) : EMPTY_DRAFT));
  const [nextKey, setNextKey] = useState(0);
  const creating = fixedName === undefined && from === undefined;
  const nameErr = creating ? nameProblem(name) : null;
  const nameMsg = nameErr ? t(`workloads.problem.${nameErr}` as never) : undefined;
  const { request, errors } = buildExecRequest(draft);
  const warnings = draftRegexWarnings(draft.params);
  const set = <K extends keyof ExecDraft>(k: K, v: ExecDraft[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const setParam = (key: string, patch: Partial<ParamDraft>) =>
    setDraft((d) => ({ ...d, params: d.params.map((p) => (p.key === key ? { ...p, ...patch } : p)) }));

  return (
    <ConfirmDialog
      title={creating ? t('execProfiles.version.createTitle') : t('execProfiles.version.title', { name: name || '-' })}
      confirmLabel={t('execProfiles.version.confirm')}
      reauth="exec-profile-version"
      confirmDisabled={!request || nameErr !== null || name.trim() === ''}
      run={async () => {
        if (!request || !name.trim()) return null;
        const p = await api.createExecProfileVersion(name.trim(), request);
        return t('execProfiles.version.created', { name: p.name, version: p.version });
      }}
      onClose={onClose}
    >
      <div className="row g-2">
        {creating && (
          <Field label={t('execProfiles.version.name')} className="col-12" error={nameMsg}>
            <input className={ctl(nameMsg)} value={name} onChange={(e) => setName(e.target.value)} spellCheck={false} autoComplete="off" />
          </Field>
        )}
        <Field label={t('execProfiles.version.description')} className="col-12">
          <input className="form-control" value={draft.description} onChange={(e) => set('description', e.target.value)} autoComplete="off" />
        </Field>
        <Field label={t('execProfiles.version.shell')} className="col-12">
          <label className="form-check">
            <input className="form-check-input" type="checkbox" checked={draft.shell} onChange={(e) => set('shell', e.target.checked)} />
            <span className="form-check-label">{t('execProfiles.version.shellHint')}</span>
          </label>
        </Field>
        {!draft.shell && (
          <Field label={t('execProfiles.version.argv')} className="col-12">
            <textarea className="form-control font-monospace" rows={3} value={draft.argv} onChange={(e) => set('argv', e.target.value)} spellCheck={false} />
            <span className="form-hint">{t('execProfiles.version.argvHint')}</span>
          </Field>
        )}
        <Field label={t('execProfiles.version.maxRuntime')} className="col-md-6">
          <input className="form-control" type="number" min={1} max={3600} value={draft.maxRuntime} onChange={(e) => set('maxRuntime', e.target.value)} />
        </Field>
        <Field label={t('execProfiles.version.pty')} className="col-md-6">
          <label className="form-check">
            <input className="form-check-input" type="checkbox" checked={draft.pty} onChange={(e) => set('pty', e.target.checked)} />
            <span className="form-check-label">{t('execProfiles.version.ptyHint')}</span>
          </label>
        </Field>
      </div>

      <h3 className="h5 mt-2">{t('execProfiles.version.paramsTitle')}</h3>
      <p className="text-secondary small">{t('execProfiles.version.paramsHint')}</p>
      {draft.params.map((p) => (
        <div className="row g-2 align-items-end mb-2" key={p.key}>
          <div className="col-md-3">
            <input
              className="form-control"
              aria-label={t('execProfiles.version.paramName')}
              placeholder={t('execProfiles.version.paramName')}
              value={p.name}
              onChange={(e) => setParam(p.key, { name: e.target.value })}
              spellCheck={false}
            />
          </div>
          <div className="col-md-2">
            <select className="form-select" aria-label={t('execProfiles.version.paramKind')} value={p.kind} onChange={(e) => setParam(p.key, { kind: e.target.value as ParamDraft['kind'] })}>
              <option value="enum">{t('execProfiles.version.kindEnum')}</option>
              <option value="regex">{t('execProfiles.version.kindRegex')}</option>
            </select>
          </div>
          <div className="col-md-5">
            <input
              className="form-control font-monospace"
              aria-label={p.kind === 'enum' ? t('execProfiles.version.enumValues') : t('execProfiles.version.regex')}
              placeholder={p.kind === 'enum' ? t('execProfiles.version.enumValues') : t('execProfiles.version.regex')}
              value={p.value}
              onChange={(e) => setParam(p.key, { value: e.target.value })}
              spellCheck={false}
            />
          </div>
          <div className="col-md-2">
            <button
              type="button"
              className="btn btn-outline-danger w-100"
              onClick={() => setDraft((d) => ({ ...d, params: d.params.filter((x) => x.key !== p.key) }))}
            >
              {t('execProfiles.version.removeParam')}
            </button>
          </div>
        </div>
      ))}
      <button
        type="button"
        className="btn btn-sm mb-3"
        onClick={() => {
          setNextKey((n) => n + 1);
          set('params', [...draft.params, { key: `n${nextKey}`, name: '', kind: 'enum', value: '' }]);
        }}
      >
        {t('execProfiles.version.addParam')}
      </button>

      {warnings.length > 0 && (
        <Alert kind="warn">
          <div className="fw-bold mb-1">{t('execProfiles.regex.title')}</div>
          <ul className="mb-0 ps-3">
            {warnings.map((w) => (
              <li key={w.name}>
                <code>{w.name}</code>: {w.reasons.map((r) => t(REASON_KEY[r] as never)).join(' · ')}
              </li>
            ))}
          </ul>
        </Alert>
      )}
      {errors.length > 0 && (
        <Alert kind="error">
          <ul className="mb-0 ps-3">
            {errors.map((e, i) => {
              const k = problemKey(e);
              return <li key={i}>{t(k.key, { name: k.name })}</li>;
            })}
          </ul>
        </Alert>
      )}
      <p className="text-secondary small mb-0">{t('execProfiles.version.immutable')}</p>
    </ConfirmDialog>
  );
}
