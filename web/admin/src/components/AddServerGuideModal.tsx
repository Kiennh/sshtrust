import type { Server } from '../api/types';
import { InstallGuide } from './InstallGuide';
import { Modal } from './ui';

/** Hiện ngay sau khi tạo server: các bước cài node + lệnh sao chép được. */
export function AddServerGuideModal({ server, nodeClientSecret, onClose }: { server: Server; nodeClientSecret?: string; onClose: () => void }) {
  return (
    <Modal title={`Server ${server.name} đã tạo: cài đặt node`} onClose={onClose} wide>
      <div className="modal-body">
        <InstallGuide server={server} onEdit={onClose} onDone={onClose} nodeClientSecret={nodeClientSecret} />
      </div>
      <div className="modal-footer">
        <span className="text-secondary small me-auto">Có thể mở lại hướng dẫn này ở trang chi tiết server.</span>
        <button type="button" className="btn" onClick={onClose}>
          Đóng
        </button>
      </div>
    </Modal>
  );
}
