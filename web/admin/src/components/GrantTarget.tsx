import { Link } from 'react-router-dom';
import type { Grant } from '../api/types';
import { targetView } from '../lib/grantTarget';
import { Badge } from './ui';
import { useTranslation } from 'react-i18next';

type TargetFields = Parameters<typeof targetView>[0] & Pick<Grant, 'account'>;

/**
 * Ô "Account : mục tiêu" của một grant. Grant nhóm/tag (0.10.0) có `server` và `principal` rỗng nên không dựng
 * "server:account": hiện account cùng badge loại mục tiêu và tên nhóm/tag (link sang trang tương ứng).
 */
export function GrantTarget({ grant }: { grant: TargetFields }) {
  const { t } = useTranslation();
  const v = targetView(grant);
  const name = v.link ? <Link to={v.link}>{v.name}</Link> : <>{v.name}</>;
  if (v.type === 'server') {
    return (
      <>
        <code>{grant.account}</code>:{name} {grant.account === 'root' && <Badge kind="bad">root</Badge>}
      </>
    );
  }
  return (
    <>
      <code>{grant.account}</code> {grant.account === 'root' && <Badge kind="bad">root</Badge>}
      <div className="small">
        <Badge kind={v.type === 'tag' ? 'subject-role' : 'subject-group'}>{v.typeLabel}</Badge>
        {name}
        <span className="text-secondary"> {t('grantTargetLabel.anyServerSuffix')}</span>
      </div>
    </>
  );
}
