import { useRef } from 'react';
import type { HostAllowEntry } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { describeAffected, describeRemoveError, formatServer, REMOVE_NOTE } from '../lib/hostAllow';
import { ConfirmDialog, type ConfirmOutcome } from './ConfirmDialog';

/**
 * Hộp thoại "Gỡ mẫu host_allow": thao tác nguy hiểm (đăng nhập lại/token nâng quyền). Nêu đối tượng và hậu quả:
 * liệt kê server sẽ không còn xin được host certificate MỚI; chứng chỉ đã cấp vẫn hợp lệ tới khi hết hạn.
 */
export function HostAllowRemoveDialog({ entry, onClose }: { entry: HostAllowEntry; onClose: (done: boolean) => void }) {
  const { api } = useAuth();
  // 404 (đã bị gỡ ở nơi khác): đóng hộp thoại cũng tải lại danh sách.
  const stale = useRef(false);
  const affected = entry.affected_if_removed;
  return (
    <ConfirmDialog
      title="Gỡ mẫu hostname"
      danger
      confirmLabel="Gỡ mẫu"
      reauth="host-allow-remove"
      describeError={(e) => {
        const r = describeRemoveError(e);
        if (r.stale) stale.current = true;
        return r.message;
      }}
      run={async (): Promise<ConfirmOutcome> => {
        const r = await api.removeHostAllow(entry.pattern);
        return {
          outcome: true,
          kind: r.affected_servers.length > 0 ? 'warn' : 'ok',
          node: (
            <>
              <p className="mb-2">
                Đã gỡ mẫu <code>{r.pattern}</code> khỏi host_allow.
              </p>
              <p className="mb-2">{describeAffected(r.affected_servers, 'past')}</p>
              {r.affected_servers.length > 0 && (
                <ul className="mb-2">
                  {r.affected_servers.map((s) => (
                    <li key={s.id}>{formatServer(s)}</li>
                  ))}
                </ul>
              )}
              <p className="mb-0">{REMOVE_NOTE}</p>
            </>
          ),
        };
      }}
      onClose={(done) => onClose(done || stale.current)}
    >
      <p>
        Gỡ mẫu <code>{entry.pattern}</code> khỏi danh sách hostname được phép cấp host certificate
        {entry.created_by_username ? <> (do {entry.created_by_username} thêm)</> : null}.
      </p>
      <p>
        <strong>{describeAffected(affected, 'future')}</strong>
      </p>
      {affected.length > 0 && (
        <ul>
          {affected.map((s) => (
            <li key={s.id}>{formatServer(s)}</li>
          ))}
        </ul>
      )}
      <ul>
        <li>
          <strong>Chỉ ngăn cấp mới.</strong> Host certificate đã cấp vẫn hợp lệ tới khi hết hạn: gỡ mẫu không đưa chúng vào KRL (không thu hồi); server không bị sửa.
          Muốn thu hồi cert của một server thì phải xóa server, đổi hostname, đổi/bỏ node client hoặc xoay secret của node.
        </li>
        <li>
          Từ lúc gỡ, tạo/sửa server có <code>node_client</code> với hostname không khớp mẫu nào khác bị CA từ chối (400).
        </li>
        <li>Muốn cấp lại, thêm mẫu lần nữa (cũng là thao tác cần đăng nhập gần đây).</li>
      </ul>
    </ConfirmDialog>
  );
}
