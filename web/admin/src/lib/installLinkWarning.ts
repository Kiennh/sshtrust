import type { Features, Server } from '../api/types';
import { canRotateNodeSecret } from './nodeSecret';

export interface InstallLinkWarning {
  /** Dòng đầu, in đậm. */
  headline: string;
  /** Các ý còn lại, mỗi ý một dòng. */
  points: string[];
  /** Hướng xử lý khi nghi ngờ đã lộ; luôn có, nhưng chỉ nhắc nút "Tạo lại secret" khi nút đó thật sự hiện. */
  suspicion: string;
}

/**
 * Cảnh báo đặt ngay dưới ô lệnh/link cài (chỗ có nút Sao chép).
 *
 * Sự thật theo hành vi của CA: GET `/i/<token>` đầu tiên (trước hạn) trả script có nhúng secret ĐANG DÙNG của
 * client node và đánh dấu phiên đã dùng; HEAD/OPTIONS không tiêu phiên. Trình xem trước link (Slack, Teams,
 * Zalo...) thường gửi GET, nên nó nhận được secret trong khi node thật không hề biết. Secret vẫn còn hiệu lực
 * sau đó (phiên cài không xoay secret) cho tới khi admin tạo lại secret.
 */
export function installLinkWarning(
  features: Pick<Features, 'node_client_provisioning'> | null | undefined,
  server: Pick<Server, 'node_client'>,
): InstallLinkWarning {
  const rotate = canRotateNodeSecret(features, server);
  return {
    headline: 'Link này chứa secret đang dùng của node.',
    points: [
      'KHÔNG dán vào chat, email hay ticket có xem trước link (Slack, Teams, Zalo...): trình xem trước có thể tự mở link và lấy mất secret mà bạn không hay biết.',
      'Chỉ dán thẳng vào terminal của server đích.',
    ],
    suspicion: rotate
      ? 'Nếu đã dán ở nơi khác, hoặc lệnh trên server báo phiên đã dùng/hết hạn dù bạn chưa chạy lần nào: coi như secret đã lộ, bấm "Tạo lại secret" ở đầu trang (secret cũ mất hiệu lực ngay).'
      : 'Nếu đã dán ở nơi khác, hoặc lệnh trên server báo phiên đã dùng/hết hạn dù bạn chưa chạy lần nào: coi như secret đã lộ và báo quản trị Keycloak đổi secret của client node.',
  };
}
