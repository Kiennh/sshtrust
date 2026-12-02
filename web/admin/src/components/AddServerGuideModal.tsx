import type { Server } from '../api/types';
import { InstallGuide } from './InstallGuide';
import { Modal } from './ui';
import { useTranslation } from 'react-i18next';

/** Hiện ngay sau khi tạo server: các bước cài node + lệnh sao chép được. */
export function AddServerGuideModal({ server, nodeClientSecret, onClose }: { server: Server; nodeClientSecret?: string; onClose: () => void }) {
  const { t } = useTranslation();
  return (
    <Modal title={t('addServerGuide.title', { name: server.name })} onClose={onClose} wide>
      <div className="modal-body">
        <InstallGuide server={server} onEdit={onClose} onDone={onClose} nodeClientSecret={nodeClientSecret} />
      </div>
      <div className="modal-footer">
        <span className="text-secondary small me-auto">{t('addServerGuide.reopenHint')}</span>
        <button type="button" className="btn" onClick={onClose}>
          {t('addServerGuide.close')}
        </button>
      </div>
    </Modal>
  );
}
