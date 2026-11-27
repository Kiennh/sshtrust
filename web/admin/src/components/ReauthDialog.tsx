import { reauthMessage, type ReauthPurpose } from '../lib/reauth';
import { Alert, Modal } from './ui';

/**
 * Hộp thoại yêu cầu đăng nhập lại cho thao tác nguy hiểm.
 * - `elevated` (portal có client nâng quyền): xác nhận => mở cửa sổ popup Keycloak (nhập lại thông tin đăng nhập, MFA
 *   theo chính sách) để lấy token nâng quyền ngắn hạn; trang và form được GIỮ NGUYÊN và thao tác tự chạy tiếp.
 * - Không: chuyển hướng tới Keycloak như cũ (form mất, thực hiện lại thao tác sau khi quay về).
 */
export function ReauthDialog({
  purpose,
  maxAgeSeconds,
  rejectedByServer,
  elevated,
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  purpose?: ReauthPurpose;
  maxAgeSeconds?: number;
  /** true khi CA đã từ chối (reauth_required) thay vì portal tự báo trước. */
  rejectedByServer: boolean;
  /** Dùng popup + token nâng quyền (true) hay chuyển hướng (false). */
  elevated: boolean;
  /** Đang chờ người dùng đăng nhập trong cửa sổ popup. */
  busy?: boolean;
  /** Lý do lần lấy token trước không thành công (popup bị chặn/đóng, sai tài khoản...). */
  error?: string;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <Modal title="Cần đăng nhập lại" status="danger" onClose={onCancel}>
      <div className="modal-body">
        <p>{reauthMessage(purpose, maxAgeSeconds)}</p>
        {rejectedByServer && <p className="text-secondary small">CA đã từ chối thao tác vì lần đăng nhập gần nhất quá cũ.</p>}
        {elevated ? (
          <Alert kind="info">
            Một cửa sổ Keycloak sẽ mở để bạn nhập lại thông tin đăng nhập. Dữ liệu đang nhập <strong>được giữ nguyên</strong>
            ; đăng nhập xong thao tác sẽ tự chạy tiếp. Quyền nâng cao chỉ tồn tại ngắn hạn trong bộ nhớ của trang này.
          </Alert>
        ) : (
          <Alert kind="warn">
            Bạn sẽ được chuyển tới Keycloak để nhập lại thông tin đăng nhập. Dữ liệu đang nhập trong form{' '}
            <strong>không được giữ lại</strong>; sau khi quay về hãy thực hiện lại thao tác.
          </Alert>
        )}
        {error && <Alert kind="error">{error}</Alert>}
      </div>
      <div className="modal-footer">
        <button type="button" className="btn" disabled={busy} onClick={onCancel}>
          Hủy
        </button>
        <button type="button" className="btn btn-primary" disabled={busy} onClick={onConfirm}>
          {busy ? 'Đang chờ đăng nhập…' : 'Đăng nhập lại'}
        </button>
      </div>
    </Modal>
  );
}
