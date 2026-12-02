import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { SafeTrans } from '../i18n/SafeTrans';
import { Link, useSearchParams } from 'react-router-dom';
import type { Grant } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog, RevokedCerts } from '../components/ConfirmDialog';
import { GrantForm, type GrantDraft } from '../components/GrantForm';
import { GrantSubject } from '../components/GrantSubject';
import { GrantTarget } from '../components/GrantTarget';
import { Alert, Badge, Empty, EnvBadge, ErrorBox, Field, ctl, FilterCard, Icon, Loading, PageHeader, TABLE_CLASS, TableWrap } from '../components/ui';
import { fmtTime } from '../lib/format';
import { buildMatrix } from '../lib/grantMatrix';
import {
  DEFAULT_PAGE_SIZE,
  PAGE_SIZES,
  countExpired,
  describePage,
  formatTarget,
  normalizeSubject,
  pageRange,
  pagerCursor,
  pagerFor,
  pagerIndex,
  pagerKey,
  pagerNext,
  pagerPrev,
  pagerStart,
  parseTypeParam,
  subjectFilter,
  subjectParams,
  type SubjectTypeChoice,
} from '../lib/grantList';
import { deleteConsequence, deleteFollowUp, subjectText, subjectView, viewText } from '../lib/grantSubject';
import { parseTargetParams, principalScope, targetDeleteNote, targetFilter, targetKey, targetParams, type TargetChoice } from '../lib/grantTarget';
import { useAsync } from '../lib/useAsync';
import { validateSubject } from '../lib/validate';

export function GrantsPage() {
  const { t } = useTranslation();
  const { api } = useAuth();
  const [sp, setSp] = useSearchParams();
  const view = sp.get('view') === 'subject' ? 'subject' : 'server';
  const servers = useAsync(() => api.listServers(), [api]);
  const [adding, setAdding] = useState<GrantDraft | null>(null);
  const [deleting, setDeleting] = useState<Grant | null>(null);
  const [version, setVersion] = useState(0);
  const refresh = () => setVersion((v) => v + 1);

  const setParams = (next: Record<string, string>) => setSp(new URLSearchParams(next), { replace: true });

  return (
    <>
      <PageHeader
        title={t('pages.grants.title')}
        actions={
          <button className="btn btn-primary" disabled={!servers.data} onClick={() => setAdding({ serverId: sp.get('server') ?? undefined })}>
            <Icon name="plus" />
            <span className="ms-1">{t('pages.grants.add')}</span>
          </button>
        }
      />
      <ul className="nav nav-tabs mb-3" role="tablist">
        <li className="nav-item" role="presentation">
          <button role="tab" aria-selected={view === 'server'} className={`nav-link${view === 'server' ? ' active' : ''}`} onClick={() => setParams({})}>
            {t('pages.grants.byServer')}
          </button>
        </li>
        <li className="nav-item" role="presentation">
          <button
            role="tab"
            aria-selected={view === 'subject'}
            className={`nav-link${view === 'subject' ? ' active' : ''}`}
            onClick={() => setParams({ view: 'subject' })}
          >
            {t('pages.grants.bySubject')}
          </button>
        </li>
      </ul>
      <ErrorBox message={servers.error} onRetry={servers.reload} />
      {servers.loading && !servers.data && <Loading />}
      {servers.data &&
        (view === 'server' ? (
          <ByServer
            servers={servers.data}
            serverId={sp.get('server') ?? ''}
            onSelect={(id) => setParams(id ? { server: id } : {})}
            version={version}
            onAdd={setAdding}
            onDelete={setDeleting}
          />
        ) : (
          <BySubject
            type={parseTypeParam(sp.get('type'), sp.get('subject'))}
            subject={sp.get('subject') ?? ''}
            target={parseTargetParams(sp)}
            onChange={(type, subject, target) => setParams({ ...subjectParams(type, subject), ...targetParams(target) })}
            version={version}
            onDelete={setDeleting}
          />
        ))}
      {adding && servers.data && (
        <GrantForm
          servers={servers.data}
          draft={adding}
          onClose={(created) => {
            setAdding(null);
            if (created) refresh();
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title={t('pages.grants.delete')}
          danger
          confirmLabel={t('pages.grants.delete')}
          run={async () => {
            const r = await api.deleteGrant(deleting.id);
            return <RevokedCerts n={r.revoked_certs} prefix={t('pages.grants.deletedPrefix')} />;
          }}
          onClose={(done) => {
            setDeleting(null);
            if (done) refresh();
          }}
        >
          <GrantDeleteIntro grant={deleting} />
        </ConfirmDialog>
      )}
    </>
  );
}

/**
 * Nội dung hộp "Xóa quyền". Người dùng, nhóm, server, account, tag là dữ liệu do người dùng/CA cung cấp: chỉ đi qua `text`.
 */
export function GrantDeleteIntro({ grant }: { grant: Grant }) {
  const { t } = useTranslation();
  return (
    <>
      <p>
        <SafeTrans
          i18nKey="grantsPageDelete.intro"
          text={{
            subject: subjectText(grant),
            scope: principalScope(grant),
            target: grant.target_type && grant.target_type !== 'server' ? '' : t('grantsPageDelete.onServer', { server: grant.server, account: grant.account }),
          }}
          components={{ strong: <strong />, code: <code /> }}
        />
      </p>
      <ul>
        {targetDeleteNote(grant) && <li>{targetDeleteNote(grant)}</li>}
        <li>{deleteConsequence(grant)}</li>
        <li>{deleteFollowUp(grant.subject_type)}</li>
      </ul>
    </>
  );
}

function ByServer({
  servers,
  serverId,
  onSelect,
  version,
  onAdd,
  onDelete,
}: {
  servers: import('../api/types').Server[];
  serverId: string;
  onSelect: (id: string) => void;
  version: number;
  onAdd: (d: GrantDraft) => void;
  onDelete: (g: Grant) => void;
}) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const server = servers.find((s) => s.id === serverId);
  const grants = useAsync(() => (server ? api.listGrants({ server_id: server.id }) : Promise.resolve([] as Grant[])), [api, server?.id, version]);
  const matrix = useMemo(() => (server && grants.data ? buildMatrix(server, grants.data) : null), [server, grants.data]);

  return (
    <>
      <FilterCard>
        <Field label={t('portal.server')} className="col-md-6">
          <select className="form-select" value={serverId} onChange={(e) => onSelect(e.target.value)}>
            <option value="">{t('pages.grants.selectServer')}</option>
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.env})
              </option>
            ))}
          </select>
        </Field>
      </FilterCard>
      {!server && <Empty>{t('pages.grants.noServer')}</Empty>}
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {server && grants.loading && !grants.data && <Loading />}
      {server && matrix && (
        <>
          <p>
            <Link to={`/servers/${server.id}`}>{server.name}</Link> <EnvBadge env={server.env} />{' '}
            <span className="text-secondary">
              {server.hostname}:{server.port}
            </span>
          </p>
          {matrix.rows.length === 0 ? (
            <Empty>{t('pages.grants.noAccounts')}</Empty>
          ) : matrix.subjects.length === 0 ? (
            <>
              <Empty>{t('pages.grants.noServerGrants')}</Empty>
              <MatrixAddRow server={server} onAdd={onAdd} />
            </>
          ) : (
            <TableWrap>
              <table className={`${TABLE_CLASS} matrix`}>
                <thead>
                  <tr>
                    <th>{t('portal.account')}</th>
                    {matrix.subjects.map((s) => (
                      <th key={s.key}>
                        <GrantSubject view={s.view} />
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {matrix.rows.map((r) => (
                    <tr key={r.account}>
                      <th scope="row">
                        <code>{r.account}</code> {r.account === 'root' && <Badge kind="bad">root</Badge>}
                      </th>
                      {r.cells.map((g, i) => {
                        const s = matrix.subjects[i]!;
                        return (
                          <td key={s.key} className={g?.expired ? 'dim' : undefined}>
                            {g ? (
                              <button
                                className="btn btn-sm cell cell-on"
                                title={t('pages.grants.cellTitle', { subject: subjectText(g), reason: g.reason || t('pages.grants.noReason'), createdBy: g.created_by, time: fmtTime(g.created_at) })}
                                onClick={() => onDelete(g)}
                              >
                                {g.expired ? t('portal.expired') : g.expires_at ? t('pages.grants.expiresAt', { time: fmtTime(g.expires_at) }) : '✓'}
                              </button>
                            ) : (
                              <button
                                className="btn btn-sm btn-outline-secondary cell cell-off"
                                aria-label={t('pages.grants.addAria', { subject: viewText(s.view), account: r.account })}
                                title={t('pages.grants.grant')}
                                onClick={() =>
                                  onAdd({
                                    serverId: server.id,
                                    account: r.account,
                                    subjectType: s.type,
                                    subject: s.subject,
                                  })
                                }
                              >
                                +
                              </button>
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
          <p className="text-secondary small">{t('pages.grants.matrixLegend')}</p>
          <p className="text-secondary small">{t('pages.grants.matrixDescription')}</p>
        </>
      )}
    </>
  );
}

function MatrixAddRow({ server, onAdd }: { server: import('../api/types').Server; onAdd: (d: GrantDraft) => void }) {
  const { t } = useTranslation();
  return (
    <button className="btn" onClick={() => onAdd({ serverId: server.id })}>
      {t('pages.grants.firstGrant')}
    </button>
  );
}

function BySubject({
  type,
  subject,
  target,
  onChange,
  version,
  onDelete,
}: {
  type: SubjectTypeChoice;
  subject: string;
  target: TargetChoice;
  onChange: (type: SubjectTypeChoice, subject: string, target: TargetChoice) => void;
  version: number;
  onDelete: (g: Grant) => void;
}) {
  const { t } = useTranslation();
  const { api } = useAuth();
  const users = useAsync(() => api.listUsers(), [api]);
  const [draftType, setDraftType] = useState<SubjectTypeChoice>(type);
  const [draft, setDraft] = useState(subject);
  const [draftTarget, setDraftTarget] = useState<TargetChoice>(target);
  const groups = useAsync(() => (draftTarget.type === 'server_group' ? api.listServerGroups() : Promise.resolve(undefined)), [api, draftTarget.type === 'server_group']);
  const tags = useAsync(() => (draftTarget.type === 'tag' ? api.listTags() : Promise.resolve(undefined)), [api, draftTarget.type === 'tag']);
  const [err, setErr] = useState<string | undefined>();
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);
  // Đồng bộ ô nhập khi URL đổi từ ngoài (bấm tab, link từ trang người dùng).
  useEffect(() => {
    setDraftType(type);
    setDraft(subject);
    setDraftTarget(target);
    setErr(undefined);
  }, [type, subject, targetKey(target)]);

  const subjectError = subject !== '' ? (type === '' ? t('pages.grants.chooseSubjectType') : validateSubject(type, subject)) : null;
  const single = subject !== '' && subjectError === null;

  // Phân trang phía CA theo con trỏ: đổi bộ lọc hoặc kích thước trang => về trang đầu (cursor cũ không dùng lại được).
  const key = pagerKey(type, subject, pageSize, targetKey(target));
  const [pagerRaw, setPager] = useState(() => pagerStart(key));
  const pager = pagerFor(pagerRaw, key);
  const index = pagerIndex(pager);
  const cursor = pagerCursor(pager);
  const grants = useAsync(
    () => (subjectError === null ? api.listGrantsPage({ ...subjectFilter(type, subject), ...targetFilter(target) }, { limit: pageSize, cursor }) : Promise.resolve(null)),
    [api, key, cursor, version],
  );
  const page = grants.data;
  // Sau khi xóa hết quyền ở trang cuối, lùi về trang trước thay vì để trang trống.
  useEffect(() => {
    if (page && !grants.loading && page.items.length === 0 && index > 0) setPager(pagerPrev(pager));
  }, [page, grants.loading]);

  return (
    <>
      <FilterCard
        onSubmit={(e) => {
          e.preventDefault();
          const s = normalizeSubject(draftType, draft);
          const msg = s === '' ? null : draftType === '' ? t('pages.grants.chooseSubjectBeforeName') : validateSubject(draftType, s);
          setErr(msg ?? undefined);
          if (!msg) onChange(draftType, s, draftTarget);
        }}
      >
        <Field label={t('pages.grants.subjectType')} className="col-md-3">
          <select
            className="form-select"
            value={draftType}
            onChange={(e) => {
              const t = e.target.value as SubjectTypeChoice;
              setDraftType(t);
              if (t === '' || t === 'everyone') setDraft('');
              setErr(undefined);
            }}
          >
            <option value="">{t('portal.all')}</option>
            <option value="user">{t('pages.grants.subjectUser')}</option>
            <option value="group">{t('pages.grants.subjectGroup')}</option>
            <option value="role">{t('pages.grants.subjectRole')}</option>
            <option value="device">{t('pages.grants.subjectDevice')}</option>
            <option value="everyone">{t('pages.grants.subjectEveryone')}</option>
          </select>
        </Field>
        <Field
          label={
            draftType === 'group'
              ? t('pages.grants.subjectLabelGroup')
              : draftType === 'role'
                ? t('pages.grants.subjectLabelRole')
              : draftType === 'user'
                ? t('pages.grants.subjectLabelUser')
                : draftType === 'device'
                  ? t('pages.grants.subjectLabelDevice')
                  : draftType === 'everyone'
                    ? t('pages.grants.subjectLabelEveryone')
                    : t('pages.grants.subjectLabelAny')
          }
          error={err}
          className="col-md-7"
        >
          <input
            className={ctl(err)}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            list={draftType === 'user' ? 'subj-users' : undefined}
            placeholder={draftType === '' ? t('pages.grants.subjectPlaceholderAny') : t('pages.grants.subjectPlaceholderType')}
            disabled={draftType === '' || draftType === 'everyone'}
            spellCheck={false}
          />
          <datalist id="subj-users">
            {users.data?.map((u) => (
              <option key={u.sub} value={u.username} />
            ))}
          </datalist>
        </Field>
        <Field label={t('pages.grants.target')} className="col-md-3">
          <select
            className="form-select"
            value={draftTarget.type}
            onChange={(e) => setDraftTarget({ type: e.target.value as TargetChoice['type'], group: '', tag: '' })}
          >
            <option value="">{t('portal.all')}</option>
            <option value="server">{t('pages.grants.targetServer')}</option>
            <option value="server_group">{t('pages.grants.targetGroup')}</option>
            <option value="tag">{t('pages.grants.targetTag')}</option>
          </select>
        </Field>
        {draftTarget.type === 'server_group' && (
          <Field label={t('pages.grants.serverGroup')} className="col-md-5">
            <select className="form-select" value={draftTarget.group} onChange={(e) => setDraftTarget({ ...draftTarget, group: e.target.value })}>
              <option value="">{t('pages.grants.allGroups')}</option>
              {groups.data?.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
            {groups.error && <div className="text-danger small">{groups.error}</div>}
          </Field>
        )}
        {draftTarget.type === 'tag' && (
          <Field label={t('pages.grants.tag')} className="col-md-5">
            <select className="form-select" value={draftTarget.tag} onChange={(e) => setDraftTarget({ ...draftTarget, tag: e.target.value })}>
              <option value="">{t('pages.grants.allTags')}</option>
              {tags.data?.map((t) => (
                <option key={t.tag} value={t.tag}>
                  {t.tag}
                </option>
              ))}
            </select>
            {tags.error && <div className="text-danger small">{tags.error}</div>}
          </Field>
        )}
        <div className="col-md-2">
          <button className="btn btn-primary w-100">{t('portal.view')}</button>
        </div>
      </FilterCard>
      {type === 'user' && single && (
        <p className="text-secondary small">
          <SafeTrans i18nKey="pages.grants.userDescription" components={{ link: <Link to={`/users/${encodeURIComponent(subject)}`} /> }} />
        </p>
      )}
      {type === 'device' && single && (
        <p className="text-secondary small">{t('pages.grants.deviceDescription')}</p>
      )}
      {type === 'everyone' && (
        <p className="text-secondary small">
          {t('pages.grants.everyoneDescription')}
        </p>
      )}
      {subjectError && <Alert kind="warn">{subjectError}</Alert>}
      <ErrorBox message={grants.error} onRetry={grants.reload} />
      {subjectError === null && grants.loading && !page && <Loading />}
      {subjectError === null && page && (
        <>
          <p className="text-secondary small" data-testid="grants-total">
            {describePage(pageRange(index, pageSize, page.items.length), page.total)}
            {countExpired(page.items) > 0 && <> ({t('pages.grants.expiredOnPage', { count: countExpired(page.items) })})</>}
          </p>
          {page.items.length === 0 ? (
            <Empty>
              {single
                ? t('pages.grants.noSubjectGrants')
                : type === '' && target.type === ''
                  ? t('pages.grants.noGrants')
                  : type === ''
                    ? t('pages.grants.noTargetGrants')
                    : t(target.type ? 'pages.grants.noTypedTargetGrants' : 'pages.grants.noTypedGrants', { subjectType: t(`pages.grants.subjectShort.${type}`) })}
            </Empty>
          ) : (
            <div className={grants.loading ? 'opacity-50' : undefined} aria-busy={grants.loading}>
              <GrantsTable grants={page.items} onDelete={onDelete} />
            </div>
          )}
          <div className="d-flex flex-wrap align-items-center gap-2 mb-3">
            <button className="btn" disabled={index === 0 || grants.loading} onClick={() => setPager(pagerPrev(pager))}>
              {t('portal.previous')}
            </button>
            <button className="btn" disabled={!page.nextCursor || grants.loading} onClick={() => setPager(pagerNext(pager, page.nextCursor))}>
              {t('portal.next')}
            </button>
            <span className="text-secondary small">{t('portal.page', { page: index + 1 })}</span>
            <label className="ms-auto d-flex align-items-center gap-2">
              <span className="text-secondary small">{t('pages.grants.pageSize')}</span>
              <select
                className="form-select form-select-sm w-auto"
                aria-label={t('grantsPage.pageSizeAria')}
                value={pageSize}
                onChange={(e) => setPageSize(Number(e.target.value))}
              >
                {PAGE_SIZES.map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </>
      )}
    </>
  );
}

function GrantsTable({ grants, onDelete }: { grants: Grant[]; onDelete: (g: Grant) => void }) {
  const { t } = useTranslation();
  return (
    <TableWrap>
      <table className={TABLE_CLASS}>
        <thead>
          <tr>
            <th title={t('pages.grants.accountTargetHint')}>{t('pages.grants.accountTarget')}</th>
            <th>{t('pages.grants.grantedTo')}</th>
            <th>{t('portal.time')}</th>
            <th>{t('portal.reason')}</th>
            <th>{t('portal.createdBy')}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {grants.map((g) => (
            <tr key={g.id} className={g.expired ? 'dim' : undefined}>
              <td title={formatTarget(g)}>
                <GrantTarget grant={g} />
              </td>
              <td>
                <GrantSubject view={subjectView(g)} />
              </td>
              <td>
                {g.expires_at ? fmtTime(g.expires_at) : t('portal.notExpired')} {g.expired && <Badge kind="bad">{t('portal.expired')}</Badge>}
              </td>
              <td>{g.reason}</td>
              <td>
                {g.created_by}
                <div className="text-secondary small">{fmtTime(g.created_at)}</div>
              </td>
              <td>
                <button className="btn btn-sm btn-outline-danger" onClick={() => onDelete(g)}>
                  {t('portal.delete')}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}
