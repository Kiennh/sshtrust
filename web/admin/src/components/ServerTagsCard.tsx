import { useMemo, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import { Link } from 'react-router-dom';
import type { Server } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { addTag, groupsOfServer, tagDiff, tagsAdded } from '../lib/serverGroups';
import { useAsync } from '../lib/useAsync';
import { ConfirmDialog, RevokedCerts, type ConfirmOutcome } from './ConfirmDialog';
import { Badge, Field, Icon, ctl } from './ui';

/**
 * Tag và nhóm của một server (0.10.0). Tag đặt bằng `PUT /v1/admin/servers/{id}/tags` (thay TOÀN BỘ tập tag): sửa cục bộ
 * rồi "Lưu tag" qua hộp xác nhận nêu rõ tag thêm (cấp quyền ngay, cần đăng nhập gần đây) và tag gỡ (thu hồi cert).
 */
/**
 * Nội dung hộp xác nhận "Lưu tag": tag thêm/gỡ và mẫu principal bị ảnh hưởng. Tên server và tag là chuỗi do người dùng
 * nhập/CA trả nên chỉ đi qua `text`; mẫu `<account>` là văn bản hiển thị, không phải markup.
 */
export function TagChangeIntro({ server, diff }: { server: Server; diff: { added: string[]; removed: string[] } }) {
  return (
    <>
      <p>
        <SafeTrans i18nKey="serverTags.dialogIntro" text={{ name: server.name, env: server.env }} components={{ strong: <strong /> }} />
      </p>
      <ul>
        {diff.added.length > 0 && (
          <li>
            <SafeTrans i18nKey="serverTags.ruleAdded" text={{ tags: diff.added.join(', ') }} components={{ strong: <strong />, code: <code /> }} />
          </li>
        )}
        {diff.removed.length > 0 && (
          <li>
            <SafeTrans
              i18nKey="serverTags.ruleRemoved"
              text={{ tags: diff.removed.join(', '), pattern: `${server.name}:<account>` }}
              components={{ strong: <strong />, code: <code /> }}
            />
          </li>
        )}
      </ul>
    </>
  );
}

export function ServerTagsCard({ server, onChanged }: { server: Server; onChanged: () => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const saved = useMemo(() => [...(server.tags ?? [])].sort(), [server.tags]);
  const [draft, setDraft] = useState<string[]>(saved);
  const [input, setInput] = useState('');
  const [err, setErr] = useState<string | undefined>();
  const [confirming, setConfirming] = useState(false);
  const known = useAsync(() => api.listTags(), [api]);
  const groups = useAsync(() => api.listServerGroups(), [api]);
  const memberOf = groupsOfServer(server, groups.data);

  const diff = tagDiff(saved, draft);
  const dirty = diff.added.length + diff.removed.length > 0;

  function add(ev: FormEvent) {
    ev.preventDefault();
    const r = addTag(draft, input);
    setErr(r.error);
    if (!r.error) {
      setDraft(r.tags);
      setInput('');
    }
  }

  return (
    <>
      <h2 className="h3 mt-4 mb-3">{t('components.serverTagsTitle', 'Tags and server groups')}</h2>
      <div className="card mb-3">
        <div className="card-body">
          <p className="text-secondary small">
            <SafeTrans
              i18nKey="serverTags.intro"
              components={{ tag: <Link to="/grants?view=subject&target=tag" />, group: <Link to="/server-groups" />, code: <code /> }}
            />
          </p>
          <ul className="tags-list list-unstyled mb-3 p-0">
            {draft.map((tg) => (
              <li key={tg} className="tag">
                <code>{tg}</code>
                {!saved.includes(tg) && <Badge kind="warn">{t('serverTags.new')}</Badge>}
                <button
                  type="button"
                  className="btn-close"
                  aria-label={t('serverTags.removeAria', { tag: tg })}
                  title={t('serverTags.remove')}
                  onClick={() => setDraft(draft.filter((x) => x !== tg))}
                />
              </li>
            ))}
            {draft.length === 0 && <li className="text-secondary">{t('serverTags.none')}</li>}
          </ul>
          <form className="row g-2 align-items-end" onSubmit={add} noValidate>
            <Field label={t('serverTags.addLabel')} error={err} className="col-sm-6 col-md-4">
              <input className={ctl(err)} value={input} onChange={(e) => setInput(e.target.value)} list="server-known-tags" spellCheck={false} autoComplete="off" placeholder="web" />
              <datalist id="server-known-tags">
                {known.data?.filter((kt) => !draft.includes(kt.tag)).map((kt) => <option key={kt.tag} value={kt.tag} />)}
              </datalist>
            </Field>
            <div className="col-auto">
              <button className="btn" disabled={!input.trim()}>
                <Icon name="plus" />
                <span className="ms-1">{t('serverTags.add')}</span>
              </button>
            </div>
            <div className="col-auto ms-auto">
              <button type="button" className="btn" disabled={!dirty} onClick={() => { setDraft(saved); setErr(undefined); }}>
                {t('serverTags.undo')}
              </button>{' '}
              <button type="button" className="btn btn-primary" disabled={!dirty} onClick={() => setConfirming(true)}>
                {t('serverTags.save')}
              </button>
            </div>
          </form>
          <div className="mt-3">
            <span className="form-label me-2">{t('serverTags.memberOf')}</span>
            {memberOf.length === 0 ? (
              <span className="text-secondary">{groups.error ? t('serverTags.groupsError') : t('serverTags.noGroup')}</span>
            ) : (
              memberOf.map((g) => (
                <Link key={g.id} to={`/server-groups/${g.id}`} className="me-2">
                  {g.name}
                </Link>
              ))
            )}
          </div>
        </div>
      </div>
      {confirming && (
        <ConfirmDialog
          title={t('serverTags.dialogTitle', { name: server.name })}
          danger={diff.removed.length > 0}
          confirmLabel={t('serverTags.save')}
          // Chỉ THÊM tag mới là cấp quyền (cần đăng nhập gần đây, 401 reauth_required xử lý như thao tác nguy hiểm khác).
          reauth={tagsAdded(saved, draft) ? 'server-tags' : undefined}
          // Chỉ gỡ tag mà CA vẫn đòi đăng nhập lại (tag vừa đổi song song): thử lại bằng token nâng quyền.
          reauthOnDemand="server-tags"
          run={async (retry) => {
            const r = await api.setServerTags(server.id, draft, { dangerous: tagsAdded(saved, draft) || retry === true });
            const none = t('serverTags.noneWord');
            const out: ConfirmOutcome = {
              outcome: true,
              kind: 'ok',
              node: (
                <>
                  {t('serverTags.saved', { added: r.added.join(', ') || none, removed: r.removed.join(', ') || none })}{' '}
                  {r.removed.length > 0 && <RevokedCerts n={r.revoked_certs} />}
                </>
              ),
            };
            return out;
          }}
          onClose={(done) => {
            setConfirming(false);
            if (done) {
              known.reload();
              onChanged();
            }
          }}
        >
          <TagChangeIntro server={server} diff={diff} />
        </ConfirmDialog>
      )}
    </>
  );
}
