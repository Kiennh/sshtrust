import type { Features, NodeClientSecretResponse, Server } from '../api/types';
import i18n from '../i18n';

/**
 * Nút "Tạo lại secret" chỉ hiện khi CA bật tự quản lý client node (keycloak.admin_api) và server có node_client.
 * CA vẫn quyết định: client không do SSHTrust tạo cho server này => 409 (hiển thị nguyên văn `error` của CA).
 */
export function canRotateNodeSecret(
  features: Pick<Features, 'node_client_provisioning'> | null | undefined,
  server: Pick<Server, 'node_client'>,
): boolean {
  return features?.node_client_provisioning === true && server.node_client.trim() !== '';
}

/** Câu báo số phiên cài bị hủy sau khi tạo lại secret. */
export function describeCancelledSessions(r: Pick<NodeClientSecretResponse, 'cancelled_install_sessions'>): string {
  const n = r.cancelled_install_sessions;
  if (!Number.isFinite(n) || n <= 0) return i18n.t('nodeSecret.noneCancelled');
  return i18n.t('nodeSecret.cancelled', { n });
}
