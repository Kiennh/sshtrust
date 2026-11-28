import { useMemo, useState } from 'react';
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
  const { api } = useAuth();
  const [query, setQuery] = useState('');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const candidates = useMemo(() => addableServers(servers, group, query), [servers, group, query]);
  const chosen = servers.filter((s) => picked.has(s.id));
  const prod = prodServers(chosen);

  return (
    <ConfirmDialog
      title={`Thêm server vào nhóm ${group.name}`}
      confirmLabel={chosen.length ? `Thêm ${chosen.length} server` : 'Thêm server'}
      reauth="group-members"
      confirmDisabled={chosen.length === 0}
      run={async () => {
        const r = await api.addServerGroupMembers(group.id, [...picked]);
        const out: ConfirmOutcome = {
          outcome: true,
          kind: 'ok',
          node: <>Đã thêm {r.added.length} server vào nhóm {group.name}{r.added.length < picked.size && ` (${picked.size - r.added.length} server đã là thành viên, bỏ qua)`}. Quyền có hiệu lực ở lần xin chứng chỉ kế tiếp.</>,
        };
        return out;
      }}
      onClose={onClose}
    >
      <p>
        {group.grants > 0 ? (
          <>
            Nhóm có <strong>{group.grants}</strong> quyền: server được thêm nhận <strong>NGAY</strong> các quyền đó (người dùng xin cert kế tiếp là
            được principal <code>&lt;server&gt;:&lt;account&gt;</code> của server mới, nếu server có account tương ứng).
          </>
        ) : (
          <>Nhóm chưa có quyền nào nên thêm thành viên lúc này chưa cấp gì; quyền cấp về sau cho nhóm sẽ phủ cả các server này.</>
        )}
      </p>
      <Field label="Tìm server chưa thuộc nhóm">
        <input type="search" className="form-control" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="tên hoặc hostname" />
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
        {candidates.length === 0 && <span className="text-secondary">Không có server nào để thêm.</span>}
      </div>
      {prod.length > 0 && (
        <Alert kind="warn" strong>
          <strong>Cảnh báo:</strong> {prod.map((s) => s.name).join(', ')} là server PROD. Quyền của nhóm cấp cho người có tên (user/nhóm/role) vẫn theo
          luật prod (step-up MFA, TTL ngắn, không cấp cho khóa phần mềm); quyền "Mọi người dùng" không áp dụng cho prod.
        </Alert>
      )}
    </ConfirmDialog>
  );
}
