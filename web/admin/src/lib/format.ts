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

export function statusLabel(status: string): string {
  const key = `status.${status}`;
  return i18n.exists(key) ? i18n.t(key as never) : status;
}
