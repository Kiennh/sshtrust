import type { Server } from '../api/types';
import { InstallGuide } from './InstallGuide';

/** Khối "Cài đặt trên server" ở trang chi tiết: hướng dẫn từng bước + lệnh điền sẵn. Không có secret. */
export function InstallCard({ server, onEdit }: { server: Server; onEdit: () => void }) {
  return (
    <>
      <h2 className="h3 mt-4 mb-3">Cài đặt trên server</h2>
      <div className="card mb-3">
        <div className="card-body">
          <InstallGuide server={server} onEdit={onEdit} />
        </div>
      </div>
    </>
  );
}
