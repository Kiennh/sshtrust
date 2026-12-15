import i18n from '../i18n';
import { buildQuery } from '../lib/query';
import { sanitizeParams, sanitizeText } from '../lib/sanitize';
import { isKnownErrorCode } from './errorCodes';
import { nodeClientHints } from '../lib/nodeClientHints';
import { needsElevatedToken } from '../lib/dangerous';
import { describeElevatedRejection } from '../lib/elevated';
import { chooseToken, routeKey, shouldRetryWithElevated } from '../lib/tokenChoice';
import { CSV_MAX_ROWS, countCsvRecords } from '../lib/csv';
import type {
  ApiErrorBody,
  AttestRequest,
  AuditFilter,
  AuditPage,
  CertFilter,
  CertPage,
  Device,
  DirectoryUser,
  Features,
  DeviceFilter,
  Grant,
  GrantFilter,
  GrantPage,
  GrantRequest,
  HostAllowDeleteResponse,
  HostAllowEntry,
  HostAllowRequest,
  HostAllowResponse,
  InstallSession,
  NodeClientSecretResponse,
  RevocationResponse,
  Server,
  ServerGroup,
  ServerGroupDeleteResponse,
  ServerGroupMembersResponse,
  ServerGroupRequest,
  ServerTagsResponse,
  TagSummary,
  ServerCreateResponse,
  ServerDeleteResponse,
  ServerRequest,
  ServerUpdateResponse,
  UserAccess,
  UserSummary,
  ExecProfile,
  ExecProfileRequest,
  ExecProfilesResponse,
  Workload,
  WorkloadAccess,
  WorkloadAccessRequest,
  WorkloadApproveRequest,
  WorkloadApproveResponse,
  WorkloadCreateRequest,
  WorkloadDeleteResponse,
  WorkloadFilter,
  WorkloadListResponse,
  WorkloadStatusResponse,
} from './types';

export class ApiError extends Error {
  readonly status: number;
  /** Giây chờ theo header Retry-After (429); vắng nếu CA không gửi hoặc trình duyệt không đọc được (CORS). */
  readonly retryAfter?: number;
  /** Mã máy đọc được trong body lỗi của CA (vd. reauth_required, keycloak_forbidden, auth_time_missing). */
  readonly code?: string;
  /** Tham số bản địa hóa do CA trả về; chỉ được chèn vào catalog đã biết. */
  readonly params?: Readonly<Record<string, string>>;
  /** Chỉ có khi code = reauth_required: số giây tối đa kể từ lần đăng nhập CA chấp nhận. */
  readonly maxAgeSeconds?: number;
  /** Chỉ có khi code = reauth_required: CA đòi token của client nâng quyền (azp) chứ không chỉ auth_time mới. */
  readonly elevated?: boolean;
  /** true khi request lỗi này đã gửi TOKEN NÂNG QUYỀN (không phải token thường). */
  readonly usedElevatedToken?: boolean;
  constructor(
    status: number,
    message: string,
    retryAfter?: number,
    extra?: {
      code?: string;
      params?: Readonly<Record<string, string>>;
      maxAgeSeconds?: number;
      elevated?: boolean;
      usedElevatedToken?: boolean;
    },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.retryAfter = retryAfter;
    this.code = extra?.code;
    this.params = extra?.params;
    this.maxAgeSeconds = extra?.maxAgeSeconds;
    this.elevated = extra?.elevated;
    this.usedElevatedToken = extra?.usedElevatedToken;
  }
}

export interface ClientOptions {
  baseUrl: string;
  /** Trả access token hiện tại (có thể làm mới); null nếu chưa đăng nhập. */
  getToken: () => Promise<string | null> | string | null;
  /**
   * Token NÂNG QUYỀN còn dùng được (chỉ ở bộ nhớ) hoặc null. Thao tác nguy hiểm (`lib/dangerous.ts`) gửi token này
   * thay cho token thường; null/vắng => gửi token thường (như khi CA chưa cấu hình client nâng quyền).
   */
  getElevatedToken?: () => Promise<string | null> | string | null;
  /**
   * Gọi khi CA trả 401 thường (token thiếu/hết hạn): UI đăng nhập lại. KHÔNG gọi với 401 `reauth_required`
   * (token còn hợp lệ nhưng đăng nhập quá cũ cho thao tác nguy hiểm): nơi gọi hỏi người dùng rồi mới đăng nhập lại.
   * KHÔNG gọi khi request đã gửi token nâng quyền (xem `onElevatedRejected`): phiên thường vẫn tốt.
   */
  onUnauthorized?: () => void;
  /**
   * Gọi khi CA trả 401 thường cho request đã gửi TOKEN NÂNG QUYỀN (vd. thiếu audience sshtrust-ca): nơi gọi phải BỎ token
   * nâng quyền đó. Portal không đăng nhập lại ngầm mà báo lỗi rõ (ApiError.usedElevatedToken = true).
   */
  onElevatedRejected?: () => void;
  fetchImpl?: typeof fetch;
}

export interface CsvExport {
  blob: Blob;
  rows: number;
  /** true khi CA báo cắt (header) hoặc đạt giới hạn 10000 dòng. */
  truncated: boolean;
  /** Chỉ có khi trình duyệt đọc được header X-SSHTrust-Next-Cursor. */
  nextCursor?: string;
}

export const CODE_REAUTH_REQUIRED = 'reauth_required';
export const CODE_KEYCLOAK_FORBIDDEN = 'keycloak_forbidden';
export const CODE_AUTH_TIME_MISSING = 'auth_time_missing';
/** 403: token của client portal thường mang realm-management/manage-clients (cấu hình Keycloak sai, CA chặn mọi /v1/admin/*). */
export const CODE_PORTAL_TOKEN_OVERPRIVILEGED = 'portal_token_overprivileged';
/** POST /v1/admin/grants (subject_type=device): 400, không có thiết bị với ID này. */
export const CODE_DEVICE_NOT_FOUND = 'device_not_found';
/** POST /v1/admin/grants (subject_type=device): 409, thiết bị đã bị thu hồi. */
export const CODE_DEVICE_REVOKED = 'device_revoked';
/** Xác nhận/gỡ xác nhận phần cứng thủ công (0.5.0): 403 cờ tắt, 403 thiết bị của chính admin, 409 các trường hợp còn lại. */
export const CODE_ADMIN_ATTESTATION_DISABLED = 'admin_attestation_disabled';
export const CODE_SELF_ATTEST = 'self_attest';
export const CODE_DEVICE_NOT_ACTIVE = 'device_not_active';
export const CODE_SOFTWARE_KEY = 'software_key';
export const CODE_PLATFORM_ATTESTED = 'platform_attested';
export const CODE_NOT_ADMIN_ATTESTED = 'not_admin_attested';
export const CODE_SELF_DELETE = 'self_delete';
export const CODE_DEVICE_DELETED = 'device_deleted';
/** /v1/admin/host-allow (0.8.0): 409 mẫu đã có / đã đủ số mẫu admin tối đa / mẫu thuộc cấu hình CA (không gỡ được). */
export const CODE_HOST_ALLOW_EXISTS = 'host_allow_exists';
export const CODE_HOST_ALLOW_LIMIT = 'host_allow_limit';
export const CODE_CONFIG_MANAGED = 'config_managed';

/** DELETE /v1/admin/host-allow: `pattern` là tham số duy nhất, mã hóa bằng encodeURIComponent ('*' => %2A như ví dụ của openapi). */
export function hostAllowRemovePath(pattern: string): string {
  return `/v1/admin/host-allow?pattern=${encodeURIComponent(pattern).replace(/\*/g, '%2A')}`;
}

/** Ba mã 403 là lỗi cấu hình/quyền Keycloak của tài khoản admin: hiển thị `error` của CA, không đăng nhập lại. */
function isKeycloakAccessCode(code: string | undefined): boolean {
  return code === CODE_KEYCLOAK_FORBIDDEN || code === CODE_AUTH_TIME_MISSING || code === CODE_PORTAL_TOKEN_OVERPRIVILEGED;
}

/** Đọc X-Next-Cursor / X-Total-Count của một trang; header vắng hoặc không phải số => bỏ trường đó. */
export function readPageHeaders(h: Pick<Headers, 'get'>): { nextCursor?: string; total?: number } {
  const next = h.get('X-Next-Cursor');
  const totalRaw = h.get('X-Total-Count');
  const total = totalRaw === null || totalRaw.trim() === '' ? NaN : Number(totalRaw);
  return {
    ...(next ? { nextCursor: next } : {}),
    ...(Number.isInteger(total) && total >= 0 ? { total } : {}),
  };
}

/**
 * Thông điệp cho lỗi HTTP, theo thứ tự ưu tiên:
 * (1) 401 reauth_required => thông điệp đăng nhập lại; 403 keycloak_* => `error` của CA (chẩn đoán có quyền cần thiết) hoặc thông điệp 403;
 * (2) mã đã biết (openapi Error.code) => `errors.<code>` với params đã sanitize; (3) mã lạ kèm `error` => `error` đã sanitize;
 * (4) không mã: 401/403 theo status, `error` (CA cũ), 404/409/khác theo status.
 */
/** Ngăn cách server:account trong principal (api.PrincipalSeparator của CA). */
const PRINCIPAL_SEPARATOR = ':';

/**
 * Tham số nội suy riêng cho một mã CA. `everyone_sensitive`: CA gửi `account` (luôn) và `server` (khi biết); ghép thành
 * principal `server:account` như CA ghi trong thông điệp, hoặc chỉ account khi thiếu server.
 */
export function paramsForCode(code: string, params: Record<string, string>): Record<string, string> {
  if (code !== 'everyone_sensitive') return params;
  const account = params.account ?? '';
  const principal = params.server && account ? `${params.server}${PRINCIPAL_SEPARATOR}${account}` : account || i18n.t('common.unknownPrincipal');
  return { ...params, principal };
}

export function messageFor(status: number, body: ApiErrorBody | null): string {
  const code = typeof body?.code === 'string' ? body.code : undefined;
  const detail = sanitizeText(body?.error);
  if (status === 401 && code === CODE_REAUTH_REQUIRED) return i18n.t('errors.reauth_required');
  // reauth_required trên 403 không đổi nghĩa: vẫn là 403 thường (không gợi ý đăng nhập lại).
  if (status === 403 && code === CODE_REAUTH_REQUIRED) return i18n.t('errors.forbidden');
  if (status === 403 && isKeycloakAccessCode(code)) return detail || i18n.t('errors.forbidden');
  if (isKnownErrorCode(code)) {
    const params = paramsForCode(code, sanitizeParams(body?.params));
    return [i18n.t(`errors.${code}` as never, params), ...nodeClientHints(code, params)].join(' ');
  }
  if (code && detail) return detail;
  if (status === 401) return i18n.t('errors.unauthorized');
  if (status === 403) return i18n.t('errors.forbidden');
  if (detail) return detail;
  if (status === 404) return i18n.t('common.notFound');
  if (status === 409) return i18n.t('common.duplicate');
  return i18n.t('common.caError', { status });
}

export function createApi(opts: ClientOptions) {
  const base = opts.baseUrl.replace(/\/+$/, '');
  const doFetch: typeof fetch = opts.fetchImpl ?? ((...a) => fetch(...a));

  // Route đã bị 403 keycloak_forbidden với token thường mà token nâng quyền chạy được: các lần sau gửi token nâng quyền
  // trước (không phải chịu một lần 403 mỗi lần gõ). Chỉ là khóa route, không giữ token.
  const preferElevated = new Set<string>();

  /** Một lần gửi với token đã chọn; lỗi HTTP ném ApiError (kèm `usedElevatedToken`). */
  async function attempt(
    method: string,
    path: string,
    choice: { token: string | null; elevated: boolean },
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<Response> {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (choice.token) headers.Authorization = `Bearer ${choice.token}`;
    const init: RequestInit = { method, headers, credentials: 'omit', cache: 'no-store', ...(signal ? { signal } : {}) };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    let res: Response;
    try {
      res = await doFetch(base + path, init);
    } catch (e) {
      // Bị hủy chủ động (gõ tiếp): để nơi gọi nhận lỗi hủy gốc, không báo "mất kết nối".
      if (signal?.aborted) throw e;
      throw new ApiError(0, i18n.t('common.networkError'));
    }
    if (!res.ok) {
      let parsed: ApiErrorBody | null = null;
      try {
        parsed = (await res.json()) as ApiErrorBody;
      } catch {
        parsed = null;
      }
      const code = typeof parsed?.code === 'string' ? parsed.code : undefined;
      const reauth = res.status === 401 && code === CODE_REAUTH_REQUIRED;
      // 401 thường => phiên hỏng, đăng nhập lại ngay. 401 reauth_required => token vẫn đúng, chỉ cần xác thực lại
      // cho thao tác nguy hiểm: không chuyển hướng ngầm, để UI giải thích và hỏi người dùng.
      // 401 thường với TOKEN NÂNG QUYỀN => token đó bị CA từ chối (thường thiếu audience): phiên thường không hỏng nên
      // KHÔNG đăng nhập lại ngầm (sẽ lặp lại mà không ai biết vì sao); bỏ token nâng quyền và báo lỗi rõ.
      const elevatedRejected = res.status === 401 && !reauth && choice.elevated;
      if (elevatedRejected) opts.onElevatedRejected?.();
      else if (res.status === 401 && !reauth) opts.onUnauthorized?.();
      const ra = Number(res.headers.get('Retry-After'));
      const maxAge = Number(parsed?.max_age_seconds);
      const elevated = reauth && parsed?.elevated === true;
      throw new ApiError(
        res.status,
        elevatedRejected ? describeElevatedRejection(sanitizeText(parsed?.error)) : messageFor(res.status, parsed),
        Number.isFinite(ra) && ra > 0 ? ra : undefined,
        {
          code,
          params: parsed?.params,
          maxAgeSeconds: reauth && Number.isFinite(maxAge) && maxAge > 0 ? maxAge : undefined,
          elevated: elevated || undefined,
          usedElevatedToken: choice.elevated || undefined,
        },
      );
    }
    return res;
  }

  /** `danger`: thao tác có điều kiện (POST server provision, PUT server đổi node_client/env) có nguy hiểm không. */
  async function send(method: string, path: string, body?: unknown, signal?: AbortSignal, danger = false): Promise<Response> {
    const key = routeKey(method, path);
    const wantElevated = needsElevatedToken(method, path, danger) || preferElevated.has(key);
    const choice = chooseToken({
      wantElevated,
      elevated: wantElevated ? await opts.getElevatedToken?.() : null,
      normal: await opts.getToken(),
    });
    try {
      return await attempt(method, path, choice, body, signal);
    } catch (e) {
      // Token thường thiếu quyền Keycloak nhưng đã có token nâng quyền còn hạn: thử lại một lần bằng token đó và nhớ route.
      if (e instanceof ApiError && !choice.elevated && opts.getElevatedToken) {
        const elevatedToken = (await opts.getElevatedToken()) ?? null;
        if (shouldRetryWithElevated({ status: e.status, code: e.code, usedElevated: false, path, hasElevated: elevatedToken !== null })) {
          const res = await attempt(method, path, { token: elevatedToken, elevated: true }, body, signal).catch((e2: unknown) => {
            preferElevated.delete(key); // token nâng quyền cũng không giúp được: không ưu tiên nữa
            throw e2;
          });
          preferElevated.add(key);
          return res;
        }
      }
      // Route từng chạy bằng token nâng quyền mà nay bị từ chối: thôi ưu tiên (token có thể đã bị bỏ/hết hạn).
      if (choice.elevated && e instanceof ApiError && (e.status === 401 || e.status === 403)) preferElevated.delete(key);
      throw e;
    }
  }

  async function json<T>(method: string, path: string, body?: unknown, signal?: AbortSignal, danger = false): Promise<T> {
    const res = await send(method, path, body, signal, danger);
    try {
      return (await res.json()) as T;
    } catch {
      throw new ApiError(res.status, i18n.t('common.caInvalidResponse'));
    }
  }

  async function none(method: string, path: string): Promise<void> {
    await send(method, path);
  }

  const enc = encodeURIComponent;

  return {
    getFeatures: () => json<Features>('GET', '/v1/admin/features'),

    // servers
    listServers: () => json<Server[]>('GET', '/v1/admin/servers'),
    getServer: (id: string) => json<Server>('GET', `/v1/admin/servers/${enc(id)}`),
    /**
     * provision_node_client=true là thao tác nguy hiểm (token nâng quyền); khi host_allow hiệu lực khác rỗng, gắn
     * node_client có sẵn cũng vậy (`opts.dangerous`, xem serverCreateIsDangerous).
     */
    createServer: (req: ServerRequest, opts: { dangerous?: boolean } = {}) =>
      json<ServerCreateResponse>('POST', '/v1/admin/servers', req, undefined, req.provision_node_client === true || opts.dangerous === true),
    /** `dangerous`: node_client/env đổi, hoặc hostname đổi khi host_allow bật (xem serverUpdateIsDangerous) => dùng token nâng quyền. */
    updateServer: (id: string, req: ServerRequest, opts: { dangerous?: boolean } = {}) =>
      json<ServerUpdateResponse>('PUT', `/v1/admin/servers/${enc(id)}`, req, undefined, opts.dangerous === true),
    deleteServer: (id: string) => json<ServerDeleteResponse>('DELETE', `/v1/admin/servers/${enc(id)}`),
    /**
     * Tạo phiên cài node (lệnh dùng một lần); phiên cũ chưa dùng của server bị hủy. ttl_seconds: 60..3600.
     * KHÔNG xoay secret của node: CA đọc secret hiện tại; node đang chạy không bị ảnh hưởng.
     */
    createInstallSession: (id: string, ttlSeconds?: number) =>
      json<InstallSession>(
        'POST',
        `/v1/admin/servers/${enc(id)}/install-sessions`,
        ttlSeconds === undefined ? undefined : { ttl_seconds: ttlSeconds },
      ),
    /**
     * Xoay (tạo lại) client secret của node do SSHTrust tạo: secret cũ mất hiệu lực NGAY, phiên cài chưa dùng bị hủy.
     * Không có body. Thao tác nguy hiểm (401 reauth_required). Secret mới chỉ có trong phản hồi này.
     */
    rotateNodeClientSecret: (id: string) =>
      json<NodeClientSecretResponse>('POST', `/v1/admin/servers/${enc(id)}/node-client/rotate-secret`),

    // host_allow (0.8.0): mẫu hostname được phép cấp host certificate cho node
    getHostAllow: (signal?: AbortSignal) => json<HostAllowResponse>('GET', '/v1/admin/host-allow', undefined, signal),
    /** Thao tác nguy hiểm (luôn cần đăng nhập gần đây/token nâng quyền). 201 => HostAllowEntry. */
    addHostAllow: (pattern: string) =>
      json<HostAllowEntry>('POST', '/v1/admin/host-allow', { pattern } satisfies HostAllowRequest),
    /** Thao tác nguy hiểm. Chỉ NGĂN CẤP MỚI: không đổi server, không thu hồi host certificate đã cấp. */
    removeHostAllow: (pattern: string) => json<HostAllowDeleteResponse>('DELETE', hostAllowRemovePath(pattern)),

    // nhóm server và tag (0.10.0)
    listServerGroups: () => json<ServerGroup[]>('GET', '/v1/admin/server-groups'),
    getServerGroup: (id: string) => json<ServerGroup>('GET', `/v1/admin/server-groups/${enc(id)}`),
    /** Không cần đăng nhập lại (nhóm mới chưa có grant). `server_ids` = thành viên ban đầu. */
    createServerGroup: (req: ServerGroupRequest) => json<ServerGroup>('POST', '/v1/admin/server-groups', req),
    /** Chỉ name/description (gửi server_ids => 400). Không đổi quyền, không thu hồi. */
    updateServerGroup: (id: string, req: Pick<ServerGroupRequest, 'name' | 'description'>) =>
      json<ServerGroup>('PUT', `/v1/admin/server-groups/${enc(id)}`, req),
    /** Xóa nhóm + mọi grant nhắm nhóm + thu hồi cert liên quan (một transaction). Không cần đăng nhập lại. */
    deleteServerGroup: (id: string) => json<ServerGroupDeleteResponse>('DELETE', `/v1/admin/server-groups/${enc(id)}`),
    /** Cấp quyền theo mọi grant của nhóm: thao tác nguy hiểm (luôn cần đăng nhập gần đây). */
    addServerGroupMembers: (id: string, serverIds: string[]) =>
      json<ServerGroupMembersResponse>('POST', `/v1/admin/server-groups/${enc(id)}/members`, { server_ids: serverIds }),
    /** Bỏ server khỏi nhóm + thu hồi cert liên quan. Không cần đăng nhập lại. */
    removeServerGroupMember: (id: string, serverId: string) =>
      json<RevocationResponse>('DELETE', `/v1/admin/server-groups/${enc(id)}/members/${enc(serverId)}`),
    /**
     * Đặt TOÀN BỘ tag của server (thay thế). THÊM ít nhất một tag là thao tác nguy hiểm (`dangerous`, xem
     * `tagsAdded`): token nâng quyền / 401 reauth_required; chỉ gỡ tag thì không cần.
     */
    setServerTags: (id: string, tags: string[], opts: { dangerous?: boolean } = {}) =>
      json<ServerTagsResponse>('PUT', `/v1/admin/servers/${enc(id)}/tags`, { tags }, undefined, opts.dangerous === true),
    listTags: () => json<TagSummary[]>('GET', '/v1/admin/tags'),

    // grants
    listGrants: (f: GrantFilter = {}) =>
      json<Grant[]>('GET', '/v1/admin/grants' + buildQuery({ ...f })),
    /**
     * Một trang grant (phân trang keyset phía CA, `limit` 1..500). `cursor` chỉ đi kèm limit (CA trả 400 nếu không).
     * Tổng/con trỏ đọc từ header X-Total-Count / X-Next-Cursor (CA đã expose qua CORS).
     */
    listGrantsPage: async (f: GrantFilter, page: { limit: number; cursor?: string }, signal?: AbortSignal): Promise<GrantPage> => {
      const res = await send('GET', '/v1/admin/grants' + buildQuery({ ...f, limit: page.limit, cursor: page.cursor }), undefined, signal);
      let items: Grant[];
      try {
        items = (await res.json()) as Grant[];
      } catch {
        throw new ApiError(res.status, i18n.t('common.caInvalidResponse'));
      }
      if (!Array.isArray(items)) throw new ApiError(res.status, i18n.t('common.caInvalidResponse'));
      return { items, ...readPageHeaders(res.headers) };
    },
    createGrant: (req: GrantRequest) => json<Grant>('POST', '/v1/admin/grants', req),
    deleteGrant: (id: string) => json<RevocationResponse>('DELETE', `/v1/admin/grants/${enc(id)}`),

    // users
    listUsers: () => json<UserSummary[]>('GET', '/v1/admin/users'),
    userAccess: (username: string) =>
      json<UserAccess>('GET', `/v1/admin/users/${enc(username)}/access`),
    revokeUser: (sub: string) => none('POST', `/v1/admin/users/${enc(sub)}/revoke`),

    /**
     * Thư mục người dùng Keycloak (cần features.user_directory). q: 2..64 ký tự đã kiểm tra ở nơi gọi;
     * limit 1..20 (CA mặc định 10). `signal` để hủy khi người dùng gõ tiếp.
     */
    searchDirectoryUsers: (q: string, limit?: number, signal?: AbortSignal) =>
      json<DirectoryUser[]>('GET', '/v1/admin/directory/users' + buildQuery({ q, limit }), undefined, signal),

    // devices
    listDevices: (f: DeviceFilter = {}) =>
      json<Device[]>('GET', '/v1/admin/devices' + buildQuery({ ...f })),
    approveDevice: (id: string) => none('POST', `/v1/admin/devices/${enc(id)}/approve`),
    /** Xoá hẳn thiết bị (0.6.0): thao tác nguy hiểm (token nâng quyền / 401 reauth_required); 204. */
    deleteDevice: (id: string) => none('DELETE', `/v1/admin/devices/${enc(id)}`),
    revokeDevice: (id: string) => none('POST', `/v1/devices/${enc(id)}/revoke`),
    /**
     * Xác nhận phần cứng thủ công (0.5.0): thao tác nguy hiểm (token nâng quyền / 401 reauth_required). `note` đã được
     * cắt khoảng trắng và kiểm ở nơi gọi (`validateAttestNote`); CA kiểm lại. Trả thiết bị dạng admin sau khi xác nhận.
     */
    attestDevice: (id: string, note: string) => json<Device>('POST', `/v1/admin/devices/${enc(id)}/attest`, { note } satisfies AttestRequest),
    /** Gỡ xác nhận thủ công: thu hồi mọi cert còn hạn của thiết bị. Không cần đăng nhập lại; dùng được cả khi cờ tắt. */
    unattestDevice: (id: string) => json<Device>('DELETE', `/v1/admin/devices/${enc(id)}/attest`),

    // certs
    listCerts: (f: CertFilter = {}, cursor?: string, limit = 100) =>
      json<CertPage>('GET', '/v1/admin/certs' + buildQuery({ ...f, limit, cursor })),

    // workload access (0.18.0): vùng quyết định, chỉ token admin người thật; thao tác cấp quyền cần đăng nhập gần đây
    // (RULES trong lib/dangerous.ts). Không có đường duyệt tự động: approveWorkloadAccess chỉ được gọi từ hành động bấm của admin.
    /** Danh sách (chỉ limit; CA chưa có con trỏ). Mỗi workload kèm mục quyền, không kèm phiếu duyệt. */
    listWorkloads: (f: WorkloadFilter = {}) => json<WorkloadListResponse>('GET', '/v1/admin/workloads' + buildQuery({ ...f })),
    getWorkload: (id: string) => json<Workload>('GET', `/v1/admin/workloads/${enc(id)}`),
    /** Đăng ký workload trước (admin): pending, chưa cấp gì cho tới khi có mục được duyệt. Cần đăng nhập gần đây. */
    createWorkload: (req: WorkloadCreateRequest) => json<Workload>('POST', '/v1/admin/workloads', req),
    /** Tạm ngưng: không cấp chứng chỉ mới, thu hồi chứng chỉ còn hạn. Không cần đăng nhập gần đây. */
    suspendWorkload: (id: string) => json<WorkloadStatusResponse>('POST', `/v1/admin/workloads/${enc(id)}/suspend`),
    /** Bỏ tạm ngưng: chỉ khi đã từng được duyệt và chưa quá review_due (409 workload_status_conflict nếu không). Cần đăng nhập gần đây. */
    resumeWorkload: (id: string) => json<Workload>('POST', `/v1/admin/workloads/${enc(id)}/resume`),
    /** Thu hồi mọi chứng chỉ còn hạn, không đổi trạng thái. Không cần đăng nhập gần đây. */
    revokeWorkloadCerts: (id: string) => json<WorkloadStatusResponse>('POST', `/v1/admin/workloads/${enc(id)}/revoke-certs`),
    /** Thêm mục quyền (pending). Cần đăng nhập gần đây. */
    addWorkloadAccess: (id: string, req: WorkloadAccessRequest) => json<WorkloadAccess>('POST', `/v1/admin/workloads/${enc(id)}/access`, req),
    /** Duyệt một mục: digest là digest mục ĐÃ XEM; narrow chỉ thu hẹp. Cần đăng nhập gần đây; không có đường tự duyệt. */
    approveWorkloadAccess: (id: string, aid: string, req: WorkloadApproveRequest) =>
      json<WorkloadApproveResponse>('POST', `/v1/admin/workloads/${enc(id)}/access/${enc(aid)}/approve`, req),
    /** Từ chối mục pending (không duyệt lại được). Không cần đăng nhập gần đây. */
    rejectWorkloadAccess: (id: string, aid: string, note?: string) =>
      json<WorkloadApproveResponse>('POST', `/v1/admin/workloads/${enc(id)}/access/${enc(aid)}/reject`, note ? { note } : {}),
    /** Thu hồi mục đã duyệt: thu hồi mọi chứng chỉ còn hạn của workload. Không cần đăng nhập gần đây. */
    revokeWorkloadAccess: (id: string, aid: string) => json<WorkloadDeleteResponse>('DELETE', `/v1/admin/workloads/${enc(id)}/access/${enc(aid)}`),

    // exec profile (0.18.0): chỉ đọc, và thêm phiên bản bất biến (cần đăng nhập gần đây)
    listExecProfiles: () => json<ExecProfilesResponse>('GET', '/v1/admin/exec-profiles'),
    /** Mọi phiên bản của một profile, kèm used_by. */
    getExecProfile: (name: string) => json<ExecProfilesResponse>('GET', `/v1/admin/exec-profiles/${enc(name)}`),
    /** Tạo phiên bản mới (CA gán số). Phiên bản cũ không đổi; tên chưa có thì đây là phiên bản 1 của profile mới. */
    createExecProfileVersion: (name: string, req: ExecProfileRequest) => json<ExecProfile>('POST', `/v1/admin/exec-profiles/${enc(name)}/versions`, req),

    // audit
    listAudit: (f: AuditFilter = {}, cursor?: string, limit = 100) =>
      json<AuditPage>('GET', '/v1/admin/audit' + buildQuery({ ...f, limit, cursor })),
    async exportAuditCsv(f: AuditFilter = {}, cursor?: string): Promise<CsvExport> {
      const res = await send('GET', '/v1/admin/audit' + buildQuery({ ...f, format: 'csv', cursor }));
      const text = await res.text();
      const rows = countCsvRecords(text);
      // Header chỉ đọc được từ trình duyệt khi CA khai Access-Control-Expose-Headers;
      // nếu không, dùng số dòng làm tín hiệu dự phòng.
      const headerTruncated = res.headers.get('X-SSHTrust-Truncated') === 'true';
      return {
        blob: new Blob(['﻿', text], { type: 'text/csv;charset=utf-8' }),
        rows,
        truncated: headerTruncated || rows >= CSV_MAX_ROWS,
        nextCursor: res.headers.get('X-SSHTrust-Next-Cursor') ?? undefined,
      };
    },
  };
}

export type Api = ReturnType<typeof createApi>;

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return i18n.t('common.unknownError');
}
