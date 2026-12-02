import i18n from '../i18n';

/**
 * Mã CA trả khi tạo node client (Keycloak) lỗi. CA ghi kèm params `orphaned` và `rollback_failed` ("true"|"false"):
 * - orphaned=true: client Keycloak có thể còn sót lại, phải xóa tay;
 * - rollback_failed=true: server vừa tạo KHÔNG hoàn tác được, phải xóa server rồi thử lại;
 * - rollback_failed=false: server đã được hoàn tác, chưa được tạo.
 * Thông điệp gốc của mã không nói những điều này, nên câu hướng dẫn được nối thêm theo giá trị params.
 */
export const NODE_CLIENT_ROLLBACK_CODES: ReadonlySet<string> = new Set(['node_client_create_failed', 'keycloak_client_exists', 'keycloak_token_rejected']);

/** Các câu hướng dẫn (vi/en) cho một lỗi CA; rỗng nếu mã không thuộc nhóm hoặc CA không gửi params. */
export function nodeClientHints(code: string, params: Record<string, string>): string[] {
  if (!NODE_CLIENT_ROLLBACK_CODES.has(code)) return [];
  const hints: string[] = [];
  if (params.orphaned === 'true') hints.push(i18n.t('nodeClientHints.orphanedClient', { node_client: params.node_client ?? '' }));
  if (params.rollback_failed === 'true') hints.push(i18n.t('nodeClientHints.rollbackFailed', { server: params.server ?? '' }));
  else if (params.rollback_failed === 'false') hints.push(i18n.t('nodeClientHints.serverNotCreated'));
  return hints;
}
