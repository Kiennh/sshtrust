import type { Server, ServerRequest } from '../api/types';
import { normHost } from './dangerous';
import i18n from '../i18n';

// Thu hồi host certificate (api/openapi.yaml 0.13.0, KRL của Host CA). Các phản hồi DELETE/PUT server và rotate-secret
// mang `revoked_host_certs`; trường vắng (CA cũ) thì không hiển thị gì.

/** "Đã thu hồi N host certificate (KRL của Host CA)." hoặc null khi CA không trả trường này. */
export function describeRevokedHostCerts(n: number | null | undefined): string | null {
  if (typeof n !== 'number' || !Number.isFinite(n)) return null;
  return i18n.t('hostCerts.revoked', { n });
}

/**
 * PUT server có thu hồi host certificate không (CA: khi hostname đổi, hoặc node_client cũ đổi/bỏ).
 * Gắn node_client mới cho server chưa có client thì không thu hồi gì (chưa có cert nào do client đó xin).
 */
export function updateRevokesHostCerts(
  current: Pick<Server, 'hostname' | 'node_client'>,
  req: Pick<ServerRequest, 'hostname' | 'node_client'>,
): boolean {
  if (normHost(req.hostname) !== normHost(current.hostname)) return true;
  const oldClient = current.node_client.trim();
  return oldClient !== '' && (req.node_client ?? '').trim() !== oldClient;
}
