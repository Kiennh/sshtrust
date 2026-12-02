import type { Features, Server } from '../api/types';
import { canRotateNodeSecret } from './nodeSecret';
import i18n from '../i18n';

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
    headline: i18n.t('installLink.headline'),
    points: [
      i18n.t('installLink.noChat'),
      i18n.t('installLink.pasteOnlyTarget'),
    ],
    suspicion: rotate
      ? i18n.t('installLink.suspicionRotate')
      : i18n.t('installLink.suspicionNoRotate'),
  };
}
