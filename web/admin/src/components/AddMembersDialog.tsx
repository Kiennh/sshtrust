import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import type { Server, ServerGroup } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { addableServers, prodServers } from '../lib/serverGroups';
import { ConfirmDialog, type ConfirmOutcome } from './ConfirmDialog';
import { Alert, Check, EnvBadge, Field } from './ui';

/**
 * Thêm server vào nhóm: CẤP quyền ngay theo mọi grant của nhóm nên là thao tác nguy hiểm (đăng nhập gần đây;
 * 401 reauth_required xử lý như thao tác khác, thử lại một lần, danh sách đã chọn được giữ nguyên).
 */
export function AddMembersDialog({ group, servers, onClose }: { group: ServerGroup; servers: Server[]; onClose: (done: boolean) => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [query, setQuery] = useState('');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const candidates = useMemo(() => addableServers(servers, group, query), [servers, group, query]);
  const chosen = servers.filter((s) => picked.has(s.id));
  const prod = prodServers(chosen);

  return (
    <ConfirmDialog
      title={t('addMembers.title', { group: group.name })}
      confirmLabel={chosen.length ? t('addMembers.confirmN', { n: chosen.length }) : t('addMembers.confirm')}
      reauth="group-members"
      confirmDisabled={chosen.length === 0}
      run={async () => {
        const r = await api.addServerGroupMembers(group.id, [...picked]);
        const skipped = picked.size - r.added.length;
        const out: ConfirmOutcome = {
          outcome: true,
          kind: 'ok',
          node:
            skipped > 0 ? (
              <SafeTrans i18nKey="addMembers.doneSkipped" values={{ added: r.added.length, skipped }} text={{ group: group.name }} />
            ) : (
              <SafeTrans i18nKey="addMembers.done" values={{ added: r.added.length }} text={{ group: group.name }} />
            ),
        };
        return out;
      }}
      onClose={onClose}
    >
      <p>
        {group.grants > 0 ? (
          <SafeTrans
            i18nKey="addMembers.hasGrants"
            values={{ grants: group.grants }}
            text={{ principal: '<server>:<account>' }}
            components={{ strong: <strong />, code: <code /> }}
          />
        ) : (
          t('addMembers.noGrants')
        )}
      </p>
      <Field label={t('addMembers.searchLabel')}>
        <input type="search" className="form-control" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t('addMembers.searchPlaceholder')} />
      </Field>
      <div className="border rounded p-2 mb-3 member-pick">
        {candidates.map((s) => (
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
            {s.name} <EnvBadge env={s.env} /> <span className="text-secondary small">{s.hostname}</span>
          </Check>
        ))}
        {candidates.length === 0 && <span className="text-secondary">{t('addMembers.noCandidates')}</span>}
      </div>
      {prod.length > 0 && (
        <Alert kind="warn" strong>
          <SafeTrans i18nKey="addMembers.prodWarning" text={{ names: prod.map((s) => s.name).join(', ') }} components={{ strong: <strong /> }} />
        </Alert>
      )}
    </ConfirmDialog>
  );
}
