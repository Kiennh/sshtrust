import { buildQuery } from '../lib/query';
import { CSV_MAX_ROWS, countCsvRecords } from '../lib/csv';
import type {
  ApiErrorBody,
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
  GrantRequest,
  InstallSession,
  RevocationResponse,
  Server,
  ServerCreateResponse,
  ServerDeleteResponse,
  ServerRequest,
  ServerUpdateResponse,
  UserAccess,
  UserSummary,
} from './types';

export class ApiError extends Error {
  readonly status: number;
  /** Giây chờ theo header Retry-After (429); vắng nếu CA không gửi hoặc trình duyệt không đọc được (CORS). */
  readonly retryAfter?: number;
  constructor(status: number, message: string, retryAfter?: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export interface ClientOptions {
  baseUrl: string;
  /** Trả access token hiện tại (có thể làm mới); null nếu chưa đăng nhập. */
  getToken: () => Promise<string | null> | string | null;
  /** Gọi khi CA trả 401 (token thiếu/hết hạn): UI đăng nhập lại. */
  onUnauthorized?: () => void;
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

function messageFor(status: number, body: ApiErrorBody | null): string {
  if (status === 401) return 'Phiên đăng nhập đã hết hạn hoặc không hợp lệ. Vui lòng đăng nhập lại.';
  if (status === 403) return 'Bạn không đủ quyền thực hiện thao tác này.';
  const m = body?.error?.trim();
  if (m) return m;
  if (status === 404) return 'Không tìm thấy.';
  if (status === 409) return 'Dữ liệu bị trùng.';
  return `Lỗi từ CA (HTTP ${status}).`;
}

export function createApi(opts: ClientOptions) {
  const base = opts.baseUrl.replace(/\/+$/, '');
  const doFetch: typeof fetch = opts.fetchImpl ?? ((...a) => fetch(...a));

  async function send(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
    const token = await opts.getToken();
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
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
      throw new ApiError(0, 'Không kết nối được tới CA. Kiểm tra mạng, địa chỉ CA và cấu hình CORS.');
    }
    if (!res.ok) {
      let parsed: ApiErrorBody | null = null;
      try {
        parsed = (await res.json()) as ApiErrorBody;
      } catch {
        parsed = null;
      }
      if (res.status === 401) opts.onUnauthorized?.();
      const ra = Number(res.headers.get('Retry-After'));
      throw new ApiError(res.status, messageFor(res.status, parsed), Number.isFinite(ra) && ra > 0 ? ra : undefined);
    }
    return res;
  }

  async function json<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const res = await send(method, path, body, signal);
    try {
      return (await res.json()) as T;
    } catch {
      throw new ApiError(res.status, 'CA trả dữ liệu không hợp lệ.');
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
    createServer: (req: ServerRequest) => json<ServerCreateResponse>('POST', '/v1/admin/servers', req),
    updateServer: (id: string, req: ServerRequest) =>
      json<ServerUpdateResponse>('PUT', `/v1/admin/servers/${enc(id)}`, req),
    deleteServer: (id: string) => json<ServerDeleteResponse>('DELETE', `/v1/admin/servers/${enc(id)}`),
    /** Tạo phiên cài node (lệnh dùng một lần); phiên cũ chưa dùng của server bị hủy. ttl_seconds: 60..3600. */
    createInstallSession: (id: string, ttlSeconds?: number) =>
      json<InstallSession>(
        'POST',
        `/v1/admin/servers/${enc(id)}/install-sessions`,
        ttlSeconds === undefined ? undefined : { ttl_seconds: ttlSeconds },
      ),

    // grants
    listGrants: (f: GrantFilter = {}) =>
      json<Grant[]>('GET', '/v1/admin/grants' + buildQuery({ ...f })),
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
    revokeDevice: (id: string) => none('POST', `/v1/devices/${enc(id)}/revoke`),

    // certs
    listCerts: (f: CertFilter = {}, cursor?: string, limit = 100) =>
      json<CertPage>('GET', '/v1/admin/certs' + buildQuery({ ...f, limit, cursor })),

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
  return 'Đã xảy ra lỗi không xác định.';
}
