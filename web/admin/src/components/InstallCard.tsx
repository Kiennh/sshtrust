import type { Server } from '../api/types';
import { InstallGuide } from './InstallGuide';
import { useTranslation } from 'react-i18next';

/** Khối "Cài đặt trên server" ở trang chi tiết: hướng dẫn từng bước + lệnh điền sẵn. Không có secret. */
export function InstallCard({ server, onEdit }: { server: Server; onEdit: () => void }) {
  const { t } = useTranslation();
  return (
    <>
      <h2 className="h3 mt-4 mb-3">{t('installCard.title')}</h2>
      <div className="card mb-3">
        <div className="card-body">
          <InstallGuide server={server} onEdit={onEdit} />
        </div>
      </div>
    </>
  );
}
