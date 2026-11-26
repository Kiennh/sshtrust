const dtf = new Intl.DateTimeFormat('vi-VN', { dateStyle: 'short', timeStyle: 'medium' });

export function fmtTime(iso: string | undefined | null): string {
  if (!iso) return '-';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : dtf.format(d);
}

export function shorten(s: string, n = 12): string {
  return s.length > n ? `${s.slice(0, n)}…` : s;
}

export const STATUS_LABELS: Record<string, string> = {
  pending: 'Chờ duyệt',
  active: 'Hoạt động',
  revoked: 'Đã thu hồi',
};
