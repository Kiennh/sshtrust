import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import type { ServerGroup } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { useAsync } from '../lib/useAsync';
import { errorMessage } from '../api/client';
import { validateGroupDescription, validateGroupName } from '../lib/serverGroups';
import { Alert, Check, EnvBadge, Field, Modal, ctl } from './ui';

/**
 * Tạo hoặc đổi tên/mô tả nhóm server. Tạo có thể chọn thành viên ban đầu (nhóm mới chưa có grant nên không cấp quyền,
 * không cần đăng nhập lại); đổi tên không đổi quyền vì grant gắn theo id nhóm.
 */
export function ServerGroupFormDialog({ group, onClose }: { group?: ServerGroup; onClose: (saved?: ServerGroup) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const servers = useAsync(() => (group ? Promise.resolve([]) : api.listServers()), [api, group?.id]);
  const [name, setName] = useState(group?.name ?? '');
  const [description, setDescription] = useState(group?.description ?? '');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [apiError, setApiError] = useState<string | undefined>();

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    const errs: Record<string, string> = {};
    const n = validateGroupName(name);
    if (n) errs.name = n;
    const d = validateGroupDescription(description);
    if (d) errs.description = d;
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    setApiError(undefined);
    try {
      const body = { name, description: description.trim() };
      const saved = group
        ? await api.updateServerGroup(group.id, body)
        : await api.createServerGroup({ ...body, ...(picked.size ? { server_ids: [...picked] } : {}) });
      onClose(saved);
    } catch (e) {
      setApiError(errorMessage(e));
      setBusy(false);
    }
  }

  return (
    <Modal title={group ? t('components.editGroup', { name: group.name }) : t('components.createGroup')} onClose={() => !busy && onClose()} wide>
      <form onSubmit={submit} noValidate>
        <div className="modal-body">
          <Field label={`${t('pages.groups.name')} (duy nhất)`} error={errors.name}>
            <input className={ctl(errors.name)} value={name} onChange={(e) => setName(e.target.value)} spellCheck={false} autoComplete="off" placeholder="web-prod" />
          </Field>
          <Field label={t('pages.groups.descriptionLabel', 'Mô tả (tùy chọn)')} error={errors.description}>
            <input className={ctl(errors.description)} value={description} onChange={(e) => setDescription(e.target.value)} />
          </Field>
          {group ? (
            <Alert>{t('pages.groups.renameNotice')} (quyền và thành viên gắn theo mã nhóm); log và nguồn quyền về sau hiện tên mới.</Alert>
          ) : (
            <fieldset className="mb-3">
              <legend className="form-label float-none">{t('pages.groups.initialMembers')}</legend>
              <div className="form-hint text-secondary small mb-2">{t('pages.groups.memberHint')} Thêm sau cần đăng nhập gần đây.</div>
              {servers.loading && !servers.data && <div className="text-secondary">{t('common.loading')}</div>}
              {servers.error && <div className="text-danger small">{servers.error}</div>}
              <div className="border rounded p-2 member-pick">
                {servers.data?.map((s) => (
                  <Check
                    key={s.id}
                    checked={picked.has(s.id)}
                    onChange={(on) =>
                      setPicked((cur) => {
                        const next = new Set(cur);
                        if (on) next.add(s.id);
                        else next.delete(s.id);
                        return next;
                      })
                    }
                  >
                    {s.name} <EnvBadge env={s.env} />
                  </Check>
                ))}
                {servers.data?.length === 0 && <span className="text-secondary">{t('components.noServers')}</span>}
              </div>
            </fieldset>
          )}
          {apiError && (
            <div className="alert alert-danger" role="alert">
              {apiError}
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" disabled={busy} onClick={() => onClose()}>
            {t('portal.cancel')}
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? t('components.saveProgress') : group ? t('portal.save') : t('pages.groups.create')}
          </button>
        </div>
      </form>
    </Modal>
  );
}
