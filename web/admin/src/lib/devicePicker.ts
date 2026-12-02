import type { Device } from '../api/types';
import { RE_DEVICE_ID } from './validate';
import i18n from '../i18n';

/** Số thiết bị tối đa hiện trong danh sách chọn (còn nữa thì nhắc gõ thêm để lọc). */
export const DEVICE_PICKER_LIMIT = 30;

/** Chỉ thiết bị chưa bị thu hồi mới cấp quyền được (pending vẫn được: có hiệu lực khi được duyệt). */
export const isGrantableDevice = (d: Pick<Device, 'status'>): boolean => d.status !== 'revoked';

/**
 * Lọc thiết bị theo chuỗi tìm (chủ, tên hoặc ID; không phân biệt hoa thường, khớp chuỗi con). Thiết bị còn dùng được
 * (active, pending) xếp trước thiết bị đã thu hồi; trong nhóm theo chủ rồi tên, ổn định.
 */
export function filterDevices(devices: readonly Device[], query: string): Device[] {
  const q = query.trim().toLowerCase();
  const hit = (d: Device) =>
    !q || d.id.toLowerCase().includes(q) || d.name.toLowerCase().includes(q) || (d.owner_username ?? '').toLowerCase().includes(q);
  const rank = (d: Device) => (d.status === 'active' ? 0 : d.status === 'pending' ? 1 : 2);
  return devices
    .filter(hit)
    .sort(
      (a, b) =>
        rank(a) - rank(b) ||
        (a.owner_username ?? '').localeCompare(b.owner_username ?? '') ||
        a.name.localeCompare(b.name) ||
        a.id.localeCompare(b.id),
    );
}

/** Chuỗi tìm là một ID thiết bị đầy đủ (32 hex, chữ hoa được chấp nhận và đưa về chữ thường) => ID đó; ngược lại null. */
export function asDeviceId(query: string): string | null {
  const q = query.trim().toLowerCase();
  return RE_DEVICE_ID.test(q) ? q : null;
}

/** Kiểm tra thiết bị đã chọn trước khi gửi: null = hợp lệ. `known` = danh sách đã tải (undefined = chưa tải/lỗi). */
export function deviceSelectionError(id: string, known: readonly Device[] | undefined): string | null {
  if (!id) return i18n.t('devicePicker.chooseOrId');
  const found = known?.find((d) => d.id === id);
  if (found && !isGrantableDevice(found)) return i18n.t('devicePicker.revoked');
  return null;
}
