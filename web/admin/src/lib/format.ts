import i18n, { languageFromI18n } from '../i18n';

export function fmtTime(iso: string | undefined | null): string {
  if (!iso) return '-';
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : new Intl.DateTimeFormat(languageFromI18n() === 'vi' ? 'vi-VN' : 'en-US', { dateStyle: 'short', timeStyle: 'medium' }).format(d);
}

export function shorten(s: string, n = 12): string {
  return s.length > n ? `${s.slice(0, n)}…` : s;
}

/** Legacy snapshot for non-React callers; UI should use statusLabel so language changes rerender. */
export const STATUS_LABELS: Record<string, string> = {
  pending: 'Chờ duyệt',
  active: 'Hoạt động',
  revoked: 'Đã thu hồi',
};

export function statusLabel(status: string): string {
  const key = `status.${status}`;
  return i18n.exists(key) ? i18n.t(key as never) : status;
}
