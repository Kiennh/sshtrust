import { useMemo, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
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
            Quyền cấp theo <Link to="/grants?view=subject&target=tag">tag</Link> hoặc <Link to="/server-groups">nhóm server</Link> phủ server này
            tự động. Tag chỉ là nhãn: tag tên <code>prod</code> không làm server thành prod (chỉ môi trường quyết định).
          </p>
          <ul className="tags-list list-unstyled mb-3 p-0">
            {draft.map((t) => (
              <li key={t} className="tag">
                <code>{t}</code>
                {!saved.includes(t) && <Badge kind="warn">mới</Badge>}
                <button type="button" className="btn-close" aria-label={`Gỡ tag ${t}`} title="Gỡ tag" onClick={() => setDraft(draft.filter((x) => x !== t))} />
              </li>
            ))}
            {draft.length === 0 && <li className="text-secondary">Chưa có tag.</li>}
          </ul>
          <form className="row g-2 align-items-end" onSubmit={add} noValidate>
            <Field label="Thêm tag" error={err} className="col-sm-6 col-md-4">
              <input className={ctl(err)} value={input} onChange={(e) => setInput(e.target.value)} list="server-known-tags" spellCheck={false} autoComplete="off" placeholder="web" />
              <datalist id="server-known-tags">
                {known.data?.filter((t) => !draft.includes(t.tag)).map((t) => <option key={t.tag} value={t.tag} />)}
              </datalist>
            </Field>
            <div className="col-auto">
              <button className="btn" disabled={!input.trim()}>
                <Icon name="plus" />
                <span className="ms-1">Thêm</span>
              </button>
            </div>
            <div className="col-auto ms-auto">
              <button type="button" className="btn" disabled={!dirty} onClick={() => { setDraft(saved); setErr(undefined); }}>
                Hoàn tác
              </button>{' '}
              <button type="button" className="btn btn-primary" disabled={!dirty} onClick={() => setConfirming(true)}>
                Lưu tag
              </button>
            </div>
          </form>
          <div className="mt-3">
            <span className="form-label me-2">Nhóm server chứa server này:</span>
            {memberOf.length === 0 ? (
              <span className="text-secondary">{groups.error ? 'không tải được danh sách nhóm' : 'không thuộc nhóm nào'}</span>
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
          title={`Lưu tag của ${server.name}`}
          danger={diff.removed.length > 0}
          confirmLabel="Lưu tag"
          // Chỉ THÊM tag mới là cấp quyền (cần đăng nhập gần đây, 401 reauth_required xử lý như thao tác nguy hiểm khác).
          reauth={tagsAdded(saved, draft) ? 'server-tags' : undefined}
          // Chỉ gỡ tag mà CA vẫn đòi đăng nhập lại (tag vừa đổi song song): thử lại bằng token nâng quyền.
          reauthOnDemand="server-tags"
          run={async (retry) => {
            const r = await api.setServerTags(server.id, draft, { dangerous: tagsAdded(saved, draft) || retry === true });
            const out: ConfirmOutcome = {
              outcome: true,
              kind: 'ok',
              node: (
                <>
                  Đã lưu tag. Thêm: {r.added.join(', ') || 'không'}; gỡ: {r.removed.join(', ') || 'không'}.{' '}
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
          <p>
            Đặt lại toàn bộ tag của server <strong>{server.name}</strong> ({server.env}).
          </p>
          <ul>
            {diff.added.length > 0 && (
              <li>
                <strong>Thêm</strong> {diff.added.map((t) => <code key={t} className="me-1">{t}</code>)}: server nhận NGAY mọi quyền đang nhắm
                các tag này (ở lần xin cert kế tiếp), nên cần đăng nhập gần đây.
              </li>
            )}
            {diff.removed.length > 0 && (
              <li>
                <strong>Gỡ</strong> {diff.removed.map((t) => <code key={t} className="me-1">{t}</code>)}: cert còn hạn mang <code>{server.name}:&lt;account&gt;</code>{' '}
                theo các quyền nhắm tag bị gỡ bị THU HỒI (đưa vào KRL); phạm vi theo chủ thể như khi xóa quyền.
              </li>
            )}
          </ul>
        </ConfirmDialog>
      )}
    </>
  );
}
