import type { Features, ServerDeleteResponse } from '../api/types';

/** Checkbox "tự tạo client Keycloak" chỉ bật được khi CA hỗ trợ và node_client khác rỗng. */
export function canProvision(features: Features | undefined | null, nodeClient: string): boolean {
  return features?.node_client_provisioning === true && nodeClient.trim() !== '';
}

/** Mô tả kết quả xử lý client Keycloak khi xóa server; warn khi chưa xóa được và có ghi chú. */
export function describeClientRemoval(r: ServerDeleteResponse): { kind: 'ok' | 'warn'; text: string } | null {
  const note = r.node_client_note?.trim();
  if (r.node_client_removed) return { kind: 'ok', text: note || 'Đã xóa client Keycloak của node.' };
  if (note) return { kind: 'warn', text: note };
  return null;
}
