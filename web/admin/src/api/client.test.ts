import { describe, expect, it, vi } from 'vitest';
import { ApiError, createApi } from './client';

type Handler = (url: string, init: RequestInit) => Response | Promise<Response>;

function setup(handler: Handler, token: string | null = 'tok') {
  const calls: { url: string; init: RequestInit }[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return handler(url, init);
  }) as unknown as typeof fetch;
  const onUnauthorized = vi.fn();
  const api = createApi({ baseUrl: 'http://ca.test/', getToken: () => token, onUnauthorized, fetchImpl });
  return { api, calls, onUnauthorized };
}

const jsonRes = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });

describe('createApi', () => {
  it('gửi bearer token, không gửi cookie, ghép URL không dư dấu /', async () => {
    const { api, calls } = setup(() => jsonRes([]));
    await api.listServers();
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/servers');
    const h = calls[0]!.init.headers as Record<string, string>;
    expect(h.Authorization).toBe('Bearer tok');
    expect(calls[0]!.init.credentials).toBe('omit');
  });

  it('không có token thì không gửi Authorization', async () => {
    const { api, calls } = setup(() => jsonRes([]), null);
    await api.listUsers();
    expect((calls[0]!.init.headers as Record<string, string>).Authorization).toBeUndefined();
  });

  it('hiển thị error tiếng Việt của CA (400/404/409)', async () => {
    for (const status of [400, 404, 409]) {
      const { api } = setup(() => jsonRes({ error: 'lỗi từ CA' }, status));
      await expect(api.getServer('x')).rejects.toMatchObject({ status, message: 'lỗi từ CA' });
    }
  });

  it('401 gọi onUnauthorized và có thông điệp đăng nhập lại', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'missing bearer token' }, 401));
    const err = await api.listServers().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(401);
    expect((err as ApiError).message).toContain('đăng nhập lại');
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('403 báo không đủ quyền và không gọi onUnauthorized', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'forbidden' }, 403));
    await expect(api.listServers()).rejects.toMatchObject({ status: 403, message: expect.stringContaining('không đủ quyền') });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('lỗi mạng => ApiError status 0', async () => {
    const { api } = setup(() => {
      throw new TypeError('Failed to fetch');
    });
    await expect(api.listServers()).rejects.toMatchObject({ status: 0 });
  });

  it('thân không phải JSON vẫn cho thông điệp theo mã', async () => {
    const { api } = setup(() => new Response('oops', { status: 500 }));
    await expect(api.listServers()).rejects.toMatchObject({ status: 500, message: expect.stringContaining('500') });
  });

  it('mã hóa path và gửi đúng method/body', async () => {
    const { api, calls } = setup((url) => (url.endsWith('/revoke') ? new Response(null, { status: 204 }) : jsonRes({ revoked_certs: 3 })));
    await api.revokeUser('a/b c');
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/users/a%2Fb%20c/revoke');
    expect(calls[0]!.init.method).toBe('POST');
    const r = await api.deleteGrant('0123');
    expect(r.revoked_certs).toBe(3);
    expect(calls[1]!.init.method).toBe('DELETE');
    await api.createGrant({ server_id: 's', account: 'a', subject_type: 'user', subject: 'kien' });
    expect((calls[2]!.init.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect(JSON.parse(calls[2]!.init.body as string)).toMatchObject({ subject: 'kien' });
  });

  it('thiết bị: duyệt dùng /v1/admin, thu hồi dùng /v1/devices', async () => {
    const { api, calls } = setup(() => new Response(null, { status: 204 }));
    await api.approveDevice('d1');
    await api.revokeDevice('d1');
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/devices/d1/approve');
    expect(calls[1]!.url).toBe('http://ca.test/v1/devices/d1/revoke');
  });

  it('phân trang cursor: truyền cursor, limit và lặp action', async () => {
    const { api, calls } = setup(() => jsonRes({ events: [], next_cursor: 'abc' }));
    const p = await api.listAudit({ user: 'kien', action: ['ssh.', 'grant.'], result: 'denied', from: '2026-01-01T00:00:00Z' }, 'cur1', 50);
    expect(p.next_cursor).toBe('abc');
    const u = new URL(calls[0]!.url);
    expect(u.pathname).toBe('/v1/admin/audit');
    expect(u.searchParams.getAll('action')).toEqual(['ssh.', 'grant.']);
    expect(u.searchParams.get('cursor')).toBe('cur1');
    expect(u.searchParams.get('limit')).toBe('50');
    expect(u.searchParams.get('user')).toBe('kien');
    expect(u.searchParams.has('server')).toBe(false);
  });

  it('listCerts: active=true và cursor', async () => {
    const { api, calls } = setup(() => jsonRes({ certs: [] }));
    await api.listCerts({ user: 'kien', active: true }, 'c2');
    const u = new URL(calls[0]!.url);
    expect(u.searchParams.get('active')).toBe('true');
    expect(u.searchParams.get('cursor')).toBe('c2');
  });

  it('CSV: format=csv, đếm dòng, đọc header cắt cụt', async () => {
    const csv = 'id,at\n1,x\n2,"a\nb"\n';
    const { api, calls } = setup(() => new Response(csv, { status: 200, headers: { 'X-SSHTrust-Truncated': 'true', 'X-SSHTrust-Next-Cursor': 'nc' } }));
    const r = await api.exportAuditCsv({ user: 'kien' });
    expect(new URL(calls[0]!.url).searchParams.get('format')).toBe('csv');
    expect(new URL(calls[0]!.url).searchParams.has('limit')).toBe(false);
    expect(r.rows).toBe(2);
    expect(r.truncated).toBe(true);
    expect(r.nextCursor).toBe('nc');
    expect(await r.blob.text()).toContain('id,at');
  });

  it('CSV: không cắt khi không có header và ít dòng', async () => {
    const { api } = setup(() => new Response('id\n1\n', { status: 200 }));
    const r = await api.exportAuditCsv({});
    expect(r.truncated).toBe(false);
    expect(r.nextCursor).toBeUndefined();
  });

  it('CSV: dự phòng khi header bị CORS che nhưng đủ 10000 dòng', async () => {
    const body = 'id\n' + Array.from({ length: 10000 }, (_, i) => String(i)).join('\n') + '\n';
    const { api } = setup(() => new Response(body, { status: 200 }));
    const r = await api.exportAuditCsv({});
    expect(r.rows).toBe(10000);
    expect(r.truncated).toBe(true);
  });

  it('CSV: lỗi 400 vẫn là ApiError', async () => {
    const { api } = setup(() => jsonRes({ error: 'tham số lạ' }, 400));
    await expect(api.exportAuditCsv({})).rejects.toMatchObject({ status: 400, message: 'tham số lạ' });
  });
  it('createInstallSession: POST đúng đường dẫn, mã hóa id, body ttl tùy chọn', async () => {
    const session = { command: 'curl -fsSL https://ca.test/i/TOKEN | sudo bash', install_url: 'https://ca.test/i/TOKEN', expires_at: '2026-01-01T00:00:00Z', ttl_seconds: 900 };
    const { api, calls } = setup(() => jsonRes(session, 201));
    expect(await api.createInstallSession('a/b')).toEqual(session);
    await api.createInstallSession('s1', 300);
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/servers/a%2Fb/install-sessions');
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.body).toBeUndefined();
    expect(calls[1]!.url).toBe('http://ca.test/v1/admin/servers/s1/install-sessions');
    expect(JSON.parse(calls[1]!.init.body as string)).toEqual({ ttl_seconds: 300 });
    expect(calls[1]!.init.cache).toBe('no-store');
  });

  it('createInstallSession: 409/502 mang thông điệp của CA', async () => {
    for (const status of [409, 502]) {
      const { api } = setup(() => jsonRes({ error: 'thông điệp từ CA' }, status));
      await expect(api.createInstallSession('s1')).rejects.toMatchObject({ status, message: 'thông điệp từ CA' });
    }
  });

  it('searchDirectoryUsers: GET đúng đường dẫn, q được mã hóa, limit và signal được truyền', async () => {
    const users = [{ username: 'kien', display_name: 'Nguyễn Kiên', email: 'kien@example.com' }];
    const { api, calls } = setup(() => jsonRes(users));
    const ctrl = new AbortController();
    const r = await api.searchDirectoryUsers('Nguyễn K&x=1#', 10, ctrl.signal);
    expect(r).toEqual(users);
    const u = new URL(calls[0]!.url);
    expect(u.pathname).toBe('/v1/admin/directory/users');
    expect(u.searchParams.get('q')).toBe('Nguyễn K&x=1#');
    expect(u.searchParams.get('limit')).toBe('10');
    expect(u.searchParams.has('x')).toBe(false);
    expect(calls[0]!.url).not.toContain('#');
    expect(calls[0]!.init.method).toBe('GET');
    expect(calls[0]!.init.signal).toBe(ctrl.signal);
    expect((calls[0]!.init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
  });

  it('searchDirectoryUsers: bỏ qua limit khi không truyền', async () => {
    const { api, calls } = setup(() => jsonRes([]));
    await api.searchDirectoryUsers('ki');
    expect(new URL(calls[0]!.url).searchParams.has('limit')).toBe(false);
  });

  it('searchDirectoryUsers: 429 mang Retry-After, 409/502 là ApiError', async () => {
    const { api } = setup(() => jsonRes({ error: 'quá nhanh' }, 429, { 'Retry-After': '7' }));
    await expect(api.searchDirectoryUsers('ki')).rejects.toMatchObject({ status: 429, retryAfter: 7 });
    for (const status of [409, 502]) {
      const { api: a } = setup(() => jsonRes({ error: 'x' }, status));
      await expect(a.searchDirectoryUsers('ki')).rejects.toMatchObject({ status });
    }
  });

  it('searchDirectoryUsers: hủy request không bị báo thành lỗi mất kết nối', async () => {
    const ctrl = new AbortController();
    const { api } = setup(() => {
      ctrl.abort();
      throw new DOMException('aborted', 'AbortError');
    });
    const err = await api.searchDirectoryUsers('ki', 10, ctrl.signal).catch((e: unknown) => e);
    expect(err).not.toBeInstanceOf(ApiError);
    expect((err as Error).name).toBe('AbortError');
  });

  it('createGrant: 400/502 của CA (không có trên Keycloak, vô hiệu hóa) giữ nguyên thông điệp', async () => {
    const { api } = setup(() => jsonRes({ error: 'người dùng "x" không có trên Keycloak' }, 400));
    await expect(api.createGrant({ server_id: 's', account: 'a', subject_type: 'user', subject: 'x' })).rejects.toMatchObject({
      status: 400,
      message: expect.stringContaining('không có trên Keycloak'),
    });
  });
});
