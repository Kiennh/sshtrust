import type { Server, ServerRequest } from '../api/types';

// MỘT chỗ duy nhất liệt kê thao tác nguy hiểm của CA (khớp openapi.yaml, 0.18.1: 22 mục, trong đó 11, 12, 16 và 17 có điều kiện). Thao tác nguy hiểm gửi token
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
// 10. DELETE /v1/admin/devices/{id}          xoá hẳn thiết bị (0.6.0)
// 11. POST   /v1/admin/servers               có node_client KHÔNG provision, khi host_allow hiệu lực khác rỗng (có điều kiện)
// 12. PUT    /v1/admin/servers/{id}          hostname đổi, server có node_client, host_allow khác rỗng        (có điều kiện)
// 13. POST   /v1/admin/host-allow            thêm mẫu hostname được cấp host certificate (0.8.0)
// 14. DELETE /v1/admin/host-allow            gỡ mẫu (0.8.0; luôn cần đăng nhập gần đây, kể cả khi có client nâng quyền)
// 15. POST   /v1/admin/server-groups/{id}/members   thêm server vào nhóm = cấp quyền theo grant của nhóm (0.10.0)
// 16. PUT    /v1/admin/servers/{id}/tags     khi THÊM ít nhất một tag mới (0.10.0; chỉ gỡ tag thì không)  (có điều kiện)
// 17. PUT    /v1/admin/servers/{id}          khi body có account MỚI so với hiện tại (0.10.0; bớt account thì không)  (có điều kiện)
// 18. POST   /v1/admin/workloads                        đăng ký workload trước (0.18.0)
// 19. POST   /v1/admin/workloads/{id}/resume               bỏ tạm ngưng (0.18.0; chỉ khi đã từng duyệt)
// 20. POST   /v1/admin/workloads/{id}/access               thêm mục quyền, pending (0.18.0)
// 21. POST   /v1/admin/workloads/{id}/access/{aid}/approve duyệt mục quyền (0.18.0; không có đường tự duyệt)
// 22. POST   /v1/admin/exec-profiles/{name}/versions       tạo phiên bản profile lệnh (0.18.0)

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
  { method: 'DELETE', path: /^\/v1\/admin\/devices\/[^/]+$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/host-allow$/, rule: 'always' },
  { method: 'DELETE', path: /^\/v1\/admin\/host-allow$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/server-groups\/[^/]+\/members$/, rule: 'always' },
  { method: 'PUT', path: /^\/v1\/admin\/servers\/[^/]+\/tags$/, rule: 'conditional' },
  // Workload access (0.18.0): đăng ký trước, thêm mục, duyệt, bỏ tạm ngưng, tạo phiên bản profile. Tạm ngưng, thu hồi,
  // từ chối và thu hồi mục KHÔNG cần đăng nhập gần đây nên không có trong danh sách này.
  { method: 'POST', path: /^\/v1\/admin\/workloads$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/workloads\/[^/]+\/resume$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/workloads\/[^/]+\/access$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/workloads\/[^/]+\/access\/[^/]+\/approve$/, rule: 'always' },
  { method: 'POST', path: /^\/v1\/admin\/exec-profiles\/[^/]+\/versions$/, rule: 'always' },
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

/** Body PUT có account mới so với hiện tại (0.10.0: thêm account = cấp quyền tiềm năng cho grant nhóm/tag). Bớt account thì không. */
export function accountsAdded(current: readonly string[] | undefined, next: readonly string[] | undefined): boolean {
  if (!current || !next) return false;
  return next.some((a) => !current.includes(a));
}

/** Chuẩn hóa hostname như CA để so sánh (chữ thường, bỏ khoảng trắng hai đầu và dấu '.' cuối). */
export function normHost(h: string | undefined): string {
  return (h ?? '').trim().toLowerCase().replace(/\.$/, '');
}

/**
 * PUT /v1/admin/servers/{id} là thao tác nguy hiểm khi node_client hoặc env thay đổi (so với server hiện có), hoặc (0.7.0)
 * khi `hostAllowActive` (features.host_allow khác rỗng) và hostname đổi trong khi server có node_client: node đó xin được
 * host certificate cho hostname mới.
 */
export function serverUpdateIsDangerous(
  current: Pick<Server, 'node_client' | 'env'> & Partial<Pick<Server, 'hostname' | 'accounts'>>,
  req: Pick<ServerRequest, 'node_client' | 'env'> & Partial<Pick<ServerRequest, 'hostname' | 'accounts'>>,
  hostAllowActive = false,
): boolean {
  if (accountsAdded(current.accounts, req.accounts)) return true;
  if ((req.node_client ?? '') !== current.node_client || req.env !== current.env) return true;
  return hostAllowActive && (req.node_client ?? '') !== '' && normHost(req.hostname) !== normHost(current.hostname);
}

/**
 * POST /v1/admin/servers là thao tác nguy hiểm khi tự tạo client Keycloak (provision), hoặc (0.7.0) khi `hostAllowActive`
 * và gắn node_client có sẵn: client đó xin được host certificate cho hostname của server.
 */
export function serverCreateIsDangerous(req: Pick<ServerRequest, 'node_client' | 'provision_node_client'>, hostAllowActive: boolean): boolean {
  return req.provision_node_client === true || (hostAllowActive && (req.node_client ?? '').trim() !== '');
}
