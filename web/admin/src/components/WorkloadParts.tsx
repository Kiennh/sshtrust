import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useFeatures } from '../auth/useFeatures';
import type { WorkloadAccess, WorkloadAccessStatus, WorkloadStatus } from '../api/types';
import { untrustedView, UNTRUSTED_MAX_CHARS, sensitiveWithoutCidr } from '../lib/workloads';
import { Alert, Badge, Loading } from './ui';

/**
 * Lời khai của workload (không tin cậy): văn bản thuần đã làm sạch, đặt trong khối code. React escape mọi ký tự;
 * không có đường nào đưa giá trị này vào markup, Trans hay chuỗi định dạng.
 */
export function UntrustedBlock({ label, value, max = UNTRUSTED_MAX_CHARS }: { label: ReactNode; value: unknown; max?: number }) {
  const { t } = useTranslation();
  const view = untrustedView(value, max);
  return (
    <div className="mb-2">
      <div className="text-secondary small">{label}</div>
      <pre className="untrusted-block mb-0">
        <code>{view.text === '' ? '—' : view.text}</code>
      </pre>
      {view.truncated && <div className="text-secondary small">{t('workloads.untrusted.truncated', { max })}</div>}
    </div>
  );
}

/** Tắt tính năng ở CA (features.workload_access = false): trang chỉ báo trạng thái, không gọi API quản trị. */
export function WorkloadFeatureGate({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const { features, loading } = useFeatures();
  if (loading) return <Loading />;
  if (features?.workload_access !== true) return <Alert kind="warn">{t('workloads.featureOff')}</Alert>;
  return <>{children}</>;
}

const WORKLOAD_STATUS_KIND: Record<WorkloadStatus, string> = {
  active: 'ok',
  pending: 'warn',
  suspended: 'bad',
  rejected: 'bad',
};

export function WorkloadStatusBadge({ status }: { status: WorkloadStatus }) {
  const { t } = useTranslation();
  return <Badge kind={WORKLOAD_STATUS_KIND[status]}>{t(`workloads.status.${status}`)}</Badge>;
}

const ACCESS_STATUS_KIND: Record<WorkloadAccessStatus, string> = {
  approved: 'ok',
  pending: 'warn',
  rejected: 'bad',
  revoked: 'bad',
};

export function AccessStatusBadge({ status }: { status: WorkloadAccessStatus }) {
  const { t } = useTranslation();
  return <Badge kind={ACCESS_STATUS_KIND[status]}>{t(`workloads.accessStatus.${status}`)}</Badge>;
}

export function SensitiveBadge({ sensitive }: { sensitive: boolean }) {
  const { t } = useTranslation();
  return sensitive ? <Badge kind="bad">{t('workloads.sensitive')}</Badge> : <Badge>{t('workloads.notSensitive')}</Badge>;
}

/** Mô tả mục quyền theo đích: server, nhóm server hoặc tag. Tên server do CA lấy từ kho (đã xác minh). */
export function targetText(a: Pick<WorkloadAccess, 'target_type' | 'servers' | 'tag'>): string {
  const t = a.target_type;
  if (t === 'server') return a.servers.map((s) => s.name).join(', ') || '-';
  if (t === 'tag') return `tag ${a.tag ?? ''}`.trim();
  return `${a.servers.length} server`;
}

/**
 * Tóm tắt rủi ro bằng lời, đặt NGAY TRƯỚC nút duyệt. Chỉ ghép các trường xác định (đích, account, profile, TTL, CIDR,
 * cờ nhạy cảm); không có đánh giá, khuyến nghị hay tóm tắt bằng mô hình. Tên workload (lời khai) không xuất hiện ở đây.
 */
export function RiskSummary({ access, effectiveCidrs, ttl }: { access: WorkloadAccess; effectiveCidrs: string[]; ttl: number }) {
  const { t } = useTranslation();
  const target = targetText(access);
  const profile = access.profile ? `${access.profile}@${access.profile_version ?? '-'}` : '';
  return (
    <div className="mb-3">
      <p className="mb-1">
        {access.profile
          ? t('workloads.risk.profile', { profile, account: access.account, target, ttl })
          : t('workloads.risk.shell', { account: access.account, target, ttl })}
      </p>
      {access.sensitive && (
        <Alert kind="error" strong>
          <div>{t('workloads.risk.sensitive')}</div>
          {access.sensitive_reasons && access.sensitive_reasons.length > 0 && (
            <div className="small">
              <code>{access.sensitive_reasons.join(', ')}</code>
            </div>
          )}
          {sensitiveWithoutCidr(access, effectiveCidrs) && <div className="mt-1">{t('workloads.risk.noCidr')}</div>}
        </Alert>
      )}
      <p className="text-secondary small mb-0">{t('workloads.risk.confirmNote')}</p>
    </div>
  );
}
