import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { AddServerGuideModal } from '../components/AddServerGuideModal';
import { NodePinnedBadge } from '../components/NodePinnedBadge';
import { ServerForm } from '../components/ServerForm';
import { Badge, Empty, EnvBadge, ErrorBox, Field, FilterCard, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import type { Server } from '../api/types';
import { groupsOfServer } from '../lib/serverGroups';
import { useAsync } from '../lib/useAsync';

export function ServersPage() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const servers = useAsync(() => api.listServers(), [api]);
  const [q, setQ] = useState('');
  const [env, setEnv] = useState('');
  // Lọc theo tag nằm trên URL (`?tag=`) để chia sẻ link và để link từ grant theo tag trỏ tới đây.
  const [sp, setSp] = useSearchParams();
  const tag = sp.get('tag') ?? '';
  // Tag/nhóm là phần bổ sung (CA cũ chưa có endpoint): lỗi không chặn danh sách server.
  const tags = useAsync(() => api.listTags(), [api]);
  const groups = useAsync(() => api.listServerGroups(), [api]);
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<{ server: Server; secret?: string } | null>(null);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (servers.data ?? []).filter(
      (s) =>
        (!env || s.env === env) &&
        (!tag || (s.tags ?? []).includes(tag)) &&
        (!needle ||
          [s.name, s.hostname, s.address ?? '', s.description, s.node_client, ...s.accounts].some((x) => x.toLowerCase().includes(needle))),
    );
  }, [servers.data, q, env, tag]);

  return (
    <>
      <PageHeader
        title={t('pages.servers.title')}
        actions={
          <button className="btn btn-primary" onClick={() => setCreating(true)}>
            <Icon name="plus" />
            <span className="ms-1">{t('pages.servers.create')}</span>
          </button>
        }
      />
      <FilterCard>
        <Field label={t('portal.search')} className="col-md-5">
          <input type="search" className="form-control" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('pages.servers.searchPlaceholder')} />
        </Field>
        <Field label="Tag" className="col-md-3">
          <select
            className="form-select"
            value={tag}
            onChange={(e) => setSp(e.target.value ? new URLSearchParams({ tag: e.target.value }) : new URLSearchParams(), { replace: true })}
          >
            <option value="">{t('portal.all')}</option>
            {/* Tag đang lọc luôn có trong danh sách, kể cả khi GET /v1/admin/tags chưa tải hoặc lỗi. */}
            {[...new Set([...(tags.data?.map((t) => t.tag) ?? []), ...(tag ? [tag] : [])])].sort().map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </Field>
        <Field label={t('portal.environment')} className="col-md-4">
          <select className="form-select" value={env} onChange={(e) => setEnv(e.target.value)}>
            <option value="">{t('portal.all')}</option>
            <option value="dev">dev</option>
            <option value="staging">staging</option>
            <option value="prod">prod</option>
          </select>
        </Field>
      </FilterCard>
      <ErrorBox message={servers.error} onRetry={servers.reload} />
      {servers.loading && !servers.data && <Loading />}
      {servers.data && (
        <TableWrap>
          <table className={TABLE_CLASS}>
            <thead>
              <tr>
                <th>{t('portal.name')}</th>
                <th>{t('portal.hostname')}</th>
                <th>{t('portal.environment')}</th>
                <th>{t('portal.account')}</th>
                <th>Tag</th>
                <th>{t('pages.groups.title')}</th>
                <th>Node client</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.id}>
                  <td>
                    <Link to={`/servers/${s.id}`}>{s.name}</Link>
                    {s.description && <div className="text-secondary small">{s.description}</div>}
                  </td>
                  <td>
                    {s.hostname}:{s.port}
                    {s.address && <div className="text-secondary small">{t('pages.servers.connected')} {s.address}</div>}
                  </td>
                  <td>
                    <EnvBadge env={s.env} />
                  </td>
                  <td>
                    {s.accounts.length === 0 ? (
                      <span className="text-secondary">{t('portal.noData')}</span>
                    ) : (
                      s.accounts.map((a) => (
                        <Badge key={a} kind={a === 'root' ? 'bad' : undefined}>
                          {a}
                        </Badge>
                      ))
                    )}
                  </td>
                  <td>
                    {(s.tags ?? []).length === 0 ? (
                      <span className="text-secondary">-</span>
                    ) : (
                      (s.tags ?? []).map((tagValue) => (
                        <Link key={tagValue} to={`/servers?tag=${encodeURIComponent(tagValue)}`} title={t('pages.servers.filterTag', { tag: tagValue })}>
                          <Badge kind={tagValue === tag ? 'ok' : undefined}>{tagValue}</Badge>
                        </Link>
                      ))
                    )}
                  </td>
                  <td>
                    {groupsOfServer(s, groups.data).length === 0 ? (
                      <span className="text-secondary">-</span>
                    ) : (
                      groupsOfServer(s, groups.data).map((g) => (
                        <Link key={g.id} to={`/server-groups/${g.id}`} className="me-2">
                          {g.name}
                        </Link>
                      ))
                    )}
                  </td>
                  <td>
                    {s.node_client ? (
                      <>
                        {s.node_client}
                        <NodePinnedBadge server={s} />
                      </>
                    ) : (
                      <span className="text-secondary">{t('pages.servers.unassigned')}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <Empty>{servers.data.length === 0 ? t('pages.servers.noServers') : t('pages.servers.noMatch')}</Empty>}
        </TableWrap>
      )}
      {creating && (
        <ServerForm
          onClose={(s, _info, secret) => {
            setCreating(false);
            if (s) {
              setCreated({ server: s, secret });
              servers.reload();
            }
          }}
        />
      )}
      {created && <AddServerGuideModal server={created.server} nodeClientSecret={created.secret} onClose={() => setCreated(null)} />}
    </>
  );
}
