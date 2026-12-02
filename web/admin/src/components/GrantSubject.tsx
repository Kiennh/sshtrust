import { Link } from 'react-router-dom';
import { shorten } from '../lib/format';
import { deviceStatusNote, subjectTypeShort, type SubjectView } from '../lib/grantSubject';
import { Badge, StatusBadge } from './ui';
import { useTranslation } from 'react-i18next';

/**
 * Ô "Được cấp cho": người dùng (link trang người dùng), nhóm (group Keycloak), role (realm role Keycloak) hoặc thiết bị (tên + chủ + trạng thái).
 * Grant thiết bị cho thiết bị `pending` vẫn hiển thị rõ trạng thái: quyền có hiệu lực khi thiết bị được duyệt.
 */
export function GrantSubject({ view }: { view: SubjectView }) {
  const { t } = useTranslation();
  const name = view.link ? <Link to={view.link}>{view.primary}</Link> : <>{view.primary}</>;
  if (view.type !== 'device') {
    return (
      <>
        {name}
        <div className="text-secondary small">
          {view.type === 'group' || view.type === 'role' ? (
            <Badge kind={view.type === 'role' ? 'subject-role' : 'subject-group'} title={view.typeLabel}>
              {subjectTypeShort(view.type)}
            </Badge>
          ) : view.type === 'everyone' ? (
            <Badge kind="warn" title={t('grantSubjectView.everyoneTitle')}>
              {t('grantSubjectView.everyoneBadge')}
            </Badge>
          ) : null}
          {view.typeLabel}
        </div>
      </>
    );
  }
  const note = deviceStatusNote(view.status);
  return (
    <>
      <span title={view.deviceId}>{name}</span>{' '}
      {view.status ? (
        <span title={note}>
          <StatusBadge status={view.status} />
        </span>
      ) : (
        <Badge kind="bad" title={note}>
          {t('grantSubjectView.noRecord')}
        </Badge>
      )}
      <div className="text-secondary small">
        {view.typeLabel}
        {view.owner && <>{t('grantSubjectView.ownerSuffix', { owner: view.owner })}</>}
        {view.deviceId && (
          <>
            {' · '}
            <code title={view.deviceId}>{shorten(view.deviceId, 8)}</code>
          </>
        )}
      </div>
      {view.status === 'pending' && <div className="text-warning small">{t('grantSubjectView.pendingEffective')}</div>}
    </>
  );
}
