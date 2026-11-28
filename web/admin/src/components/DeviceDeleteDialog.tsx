import { useRef } from 'react';
import type { Device } from '../api/types';
import { describeDeleteError, deleteConfirmText } from '../lib/deviceDelete';
import { useAuth } from '../auth/AuthProvider';
import { ConfirmDialog } from './ConfirmDialog';

/** Hộp thoại "Xoá hẳn thiết bị": thao tác nguy hiểm (đăng nhập lại/token nâng quyền), bắt gõ lại tên thiết bị. */
export function DeleteDeviceDialog({ device, onClose }: { device: Device; onClose: (done: boolean) => void }) {
  const { api } = useAuth();
  // 404: thiết bị đã biến mất => đóng hộp thoại cũng làm mới danh sách.
  const stale = useRef(false);
  const label = `${device.name} (${device.owner_username ?? 'không rõ chủ'}, ${device.platform})`;
  return (
    <ConfirmDialog
      title="Xoá hẳn thiết bị"
      danger
      confirmLabel="Xoá hẳn thiết bị"
      confirmText={deleteConfirmText(device)}
      reauth="device-delete"
      describeError={(e) => {
        const r = describeDeleteError(e);
        if (r.stale) stale.current = true;
        return r.message;
      }}
      run={async () => {
        await api.deleteDevice(device.id);
        return <>Đã xoá hẳn thiết bị {device.name}: chứng chỉ còn hạn đã được thu hồi và quyền gắn với thiết bị đã bị xoá.</>;
      }}
      onClose={(done) => onClose(done || stale.current)}
    >
      <p>
        Xoá hẳn thiết bị <strong>{label}</strong> (ID <code>{device.id}</code>, trạng thái {device.status}).
      </p>
      <ul>
        <li>
          <strong>Mọi chứng chỉ còn hạn</strong> của thiết bị bị thu hồi ngay (đưa vào KRL).
        </li>
        <li>
          Mọi quyền (grant) gắn riêng với thiết bị bị <strong>xoá</strong>.
        </li>
        <li>
          <strong>Không hoàn tác được.</strong> Khóa của thiết bị bị loại vĩnh viễn: đăng ký lại bằng đúng khóa này bị CA từ chối
          (<code>device_deleted</code>); chủ thiết bị phải tạo khóa mới và chờ duyệt lại.
        </li>
        <li>Nhật ký audit cũ được giữ nguyên; thao tác này ghi thêm <code>device.delete</code>.</li>
        <li>Chỉ muốn cắt quyền nhanh mà vẫn giữ bản ghi thì dùng "Thu hồi".</li>
      </ul>
    </ConfirmDialog>
  );
}
