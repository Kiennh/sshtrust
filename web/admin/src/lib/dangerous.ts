import type { Server, ServerRequest } from '../api/types';

// MỘT chỗ duy nhất liệt kê thao tác nguy hiểm của CA (khớp openapi.yaml, 9 thao tác). Thao tác nguy hiểm gửi token
// NÂNG QUYỀN (client `VITE_OIDC_ELEVATED_CLIENT_ID`, auth_time mới) khi đã cấu hình; mọi endpoint khác dùng token thường.
//  1. POST   /v1/admin/servers                          khi provision_node_client=true   (có điều kiện)
//  2. PUT    /v1/admin/servers/{id}                     khi node_client đổi              (có điều kiện)
//  3. PUT    /v1/admin/servers/{id}                     khi env đổi                      (có điều kiện)
//  4. DELETE /v1/admin/servers/{id}
//  5. POST   /v1/admin/servers/{id}/install-sessions
//  6. POST   /v1/admin/grants
//  7. POST   /v1/admin/servers/{id}/node-client/rotate-secret
//  8. POST   /v1/admin/devices/{id}/approve
//  9. POST   /v1/admin/devices/{id}/attest   (DELETE cùng đường dẫn chỉ rút quyền: KHÔNG nguy hiểm)

export type DangerRule = 'always' | 'conditional';

const RULES: { method: string; path: RegExp; rule: DangerRule }[] = [
  { method: 'POST', path: /^\/v1\/admin\/servers$/, rule: 'conditional' },
  { method: 'PUT', path: /^\/v1\/admin\/servers\/[^/]+$/, rule: 'conditional' },
  { method: 'DELETE', path: /^\/v1\/admin\/servers\/[^/]+$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/servers\/[^/]+\/install-sessions$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/grants$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/servers\/[^/]+\/node-client\/rotate-secret$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/devices\/[^/]+\/approve$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/devices\/[^/]+\/attest$/, rule: 'always' },
];

/** null => không phải thao tác nguy hiểm. `conditional` phụ thuộc nội dung request (nơi gọi quyết định). */
export function dangerRule(method: string, path: string): DangerRule | null {
  const p = path.split('?')[0] ?? path;
  const m = method.toUpperCase();
  return RULES.find((r) => r.method === m && r.path.test(p))?.rule ?? null;
}

/**
 * Request này có dùng token nâng quyền không? `conditionalDanger` chỉ có nghĩa với rule `conditional`
 * (POST server có provision; PUT server đổi node_client/env).
 */
export function needsElevatedToken(method: string, path: string, conditionalDanger = false): boolean {
  const r = dangerRule(method, path);
  return r === 'always' || (r === 'conditional' && conditionalDanger);
}

/** PUT /v1/admin/servers/{id} là thao tác nguy hiểm khi node_client hoặc env thay đổi (so với server hiện có). */
export function serverUpdateIsDangerous(current: Pick<Server, 'node_client' | 'env'>, req: Pick<ServerRequest, 'node_client' | 'env'>): boolean {
  return (req.node_client ?? '') !== current.node_client || req.env !== current.env;
}
