import { describe, expect, it, vi } from 'vitest';
import { ApiError, createApi, readPageHeaders } from './client';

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

  it('401 reauth_required KHÁC 401 thường: không gọi onUnauthorized, mang code và max_age_seconds', async () => {
    const { api, onUnauthorized } = setup(() =>
      jsonRes({ error: 'cần đăng nhập lại', code: 'reauth_required', max_age_seconds: 300 }, 401, {
        'WWW-Authenticate': 'Bearer error="insufficient_user_authentication", max_age="300"',
      }),
    );
    const err = (await api.deleteServer('s1').catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(401);
    expect(err.code).toBe('reauth_required');
    expect(err.maxAgeSeconds).toBe(300);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('401 thường (kể cả code lạ) vẫn gọi onUnauthorized', async () => {
    for (const body of [{ error: 'expired' }, { error: 'x', code: 'something_else' }]) {
      const { api, onUnauthorized } = setup(() => jsonRes(body, 401));
      const err = (await api.listServers().catch((e: unknown) => e)) as ApiError;
      expect(err.code).toBe((body as { code?: string }).code);
      expect(err.maxAgeSeconds).toBeUndefined();
      expect(onUnauthorized).toHaveBeenCalledOnce();
    }
  });

  it('reauth_required với max_age_seconds không hợp lệ: bỏ giá trị, vẫn là reauth', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'x', code: 'reauth_required', max_age_seconds: 'abc' }, 401));
    const err = (await api.createGrant({} as never).catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBe('reauth_required');
    expect(err.maxAgeSeconds).toBeUndefined();
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('403 keycloak_forbidden / auth_time_missing: hiển thị error của CA, không đăng nhập lại', async () => {
    for (const code of ['keycloak_forbidden', 'auth_time_missing']) {
      const { api, onUnauthorized } = setup(() => jsonRes({ error: `CA nói ${code}`, code }, 403));
      const err = (await api.searchDirectoryUsers('kien').catch((e: unknown) => e)) as ApiError;
      expect(err.status).toBe(403);
      expect(err.code).toBe(code);
      expect(err.message).toBe(`CA nói ${code}`);
      expect(onUnauthorized).not.toHaveBeenCalled();
    }
  });

  it('code reauth_required trên 403 không đổi nghĩa: vẫn là 403 thường', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'x', code: 'reauth_required' }, 403));
    await expect(api.listServers()).rejects.toMatchObject({ status: 403, message: expect.stringContaining('không đủ quyền') });
    expect(onUnauthorized).not.toHaveBeenCalled();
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

  it('rotateNodeClientSecret: POST không body, mã hóa id, trả secret mới', async () => {
    const out = { node_client: 'sshtrust-node-db1', node_client_secret: 'NEW', cancelled_install_sessions: 2 };
    const { api, calls, onUnauthorized } = setup(() => jsonRes(out));
    expect(await api.rotateNodeClientSecret('a/b')).toEqual(out);
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/servers/a%2Fb/node-client/rotate-secret');
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.body).toBeUndefined();
    expect((calls[0]!.init.headers as Record<string, string>)['Content-Type']).toBeUndefined();
    expect(calls[0]!.init.cache).toBe('no-store');
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('rotateNodeClientSecret: 401 reauth_required không gọi onUnauthorized, mang code và max_age', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'cần đăng nhập lại', code: 'reauth_required', max_age_seconds: 300 }, 401));
    await expect(api.rotateNodeClientSecret('s1')).rejects.toMatchObject({ status: 401, code: 'reauth_required', maxAgeSeconds: 300 });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('rotateNodeClientSecret: 401 thường vẫn gọi onUnauthorized', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'token không hợp lệ' }, 401));
    await expect(api.rotateNodeClientSecret('s1')).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it('rotateNodeClientSecret: 409 giữ nguyên thông điệp của CA, 403 keycloak_forbidden mang code', async () => {
    const a = setup(() => jsonRes({ error: 'client không do SSHTrust tạo cho server này' }, 409));
    await expect(a.api.rotateNodeClientSecret('s1')).rejects.toMatchObject({ status: 409, message: 'client không do SSHTrust tạo cho server này' });
    const b = setup(() => jsonRes({ error: 'Keycloak từ chối', code: 'keycloak_forbidden' }, 403));
    await expect(b.api.rotateNodeClientSecret('s1')).rejects.toMatchObject({ status: 403, code: 'keycloak_forbidden' });
    expect(b.onUnauthorized).not.toHaveBeenCalled();
  });

  describe('token nâng quyền', () => {
    const authOf = (c: { init: RequestInit }) => (c.init.headers as Record<string, string>).Authorization;
    function setupElevated(elevated: string | null) {
      const calls: { url: string; init: RequestInit }[] = [];
      const fetchImpl = (async (url: string, init: RequestInit) => {
        calls.push({ url, init });
        return jsonRes({});
      }) as unknown as typeof fetch;
      const getElevatedToken = vi.fn(() => elevated);
      const api = createApi({ baseUrl: 'http://ca.test', getToken: () => 'NORMAL', getElevatedToken, fetchImpl });
      return { api, calls, getElevatedToken };
    }

    it('thao tác nguy hiểm gửi token nâng quyền, thao tác khác gửi token thường', async () => {
      const { api, calls } = setupElevated('ELEV');
      await api.deleteServer('s1');
      await api.createInstallSession('s1');
      await api.createGrant({ server_id: 's1', account: 'a', subject_type: 'user', subject: 'u' });
      await api.rotateNodeClientSecret('s1');
      await api.approveDevice('d1');
      await api.createServer({ name: 'n', hostname: 'h', env: 'dev', provision_node_client: true, node_client: 'c' });
      await api.updateServer('s1', { name: 'n', hostname: 'h', env: 'prod' }, { dangerous: true });
      expect(calls.map(authOf)).toEqual(Array(7).fill('Bearer ELEV'));
      const before = calls.length;
      await api.listServers();
      await api.getFeatures();
      await api.deleteGrant('g1');
      await api.revokeDevice('d1');
      await api.revokeUser('sub1');
      await api.createServer({ name: 'n', hostname: 'h', env: 'dev' });
      await api.updateServer('s1', { name: 'n', hostname: 'h', env: 'dev' });
      expect(calls.slice(before).map(authOf)).toEqual(Array(7).fill('Bearer NORMAL'));
    });

    it('chưa có token nâng quyền (hoặc không cấu hình) => token thường, hành vi cũ', async () => {
      const a = setupElevated(null);
      await a.api.deleteServer('s1');
      expect(authOf(a.calls[0]!)).toBe('Bearer NORMAL');
      const calls: { url: string; init: RequestInit }[] = [];
      const api = createApi({
        baseUrl: 'http://ca.test',
        getToken: () => 'NORMAL',
        fetchImpl: (async (url: string, init: RequestInit) => {
          calls.push({ url, init });
          return jsonRes({});
        }) as unknown as typeof fetch,
      });
      await api.deleteServer('s1');
      expect(authOf(calls[0]!)).toBe('Bearer NORMAL');
    });

    it('thao tác thường không đọc token nâng quyền', async () => {
      const { api, getElevatedToken } = setupElevated('ELEV');
      await api.listServers();
      expect(getElevatedToken).not.toHaveBeenCalled();
    });

    it('401 reauth_required elevated:true => ApiError mang elevated, không gọi onUnauthorized', async () => {
      const { api, onUnauthorized } = setup(() =>
        jsonRes({ error: 'cần token nâng quyền', code: 'reauth_required', max_age_seconds: 300, elevated: true }, 401),
      );
      await expect(api.deleteServer('s1')).rejects.toMatchObject({ status: 401, code: 'reauth_required', elevated: true, maxAgeSeconds: 300 });
      expect(onUnauthorized).not.toHaveBeenCalled();
    });

    it('403 portal_token_overprivileged: hiện nguyên error của CA ở mọi endpoint, không gọi onUnauthorized', async () => {
      const body = { error: 'token của client portal mang manage-clients', code: 'portal_token_overprivileged' };
      const { api, onUnauthorized } = setup(() => jsonRes(body, 403));
      await expect(api.listServers()).rejects.toMatchObject({ status: 403, code: 'portal_token_overprivileged', message: body.error });
      await expect(api.getFeatures()).rejects.toMatchObject({ message: body.error });
      await expect(api.deleteServer('s1')).rejects.toMatchObject({ message: body.error });
      expect(onUnauthorized).not.toHaveBeenCalled();
    });

    it('elevated chỉ tính với reauth_required', async () => {
      const { api } = setup(() => jsonRes({ error: 'x', elevated: true }, 409));
      await expect(api.deleteServer('s1')).rejects.toMatchObject({ status: 409, elevated: undefined });
    });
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

  describe('token nâng quyền bị CA từ chối / thiếu quyền Keycloak', () => {
    const authOf = (c: { init: RequestInit }) => (c.init.headers as Record<string, string>).Authorization;
    function make(handler: (auth: string, url: string) => Response, elevated: { value: string | null }) {
      const calls: { url: string; init: RequestInit }[] = [];
      const fetchImpl = (async (url: string, init: RequestInit) => {
        calls.push({ url, init });
        return handler((init.headers as Record<string, string>).Authorization ?? '', url);
      }) as unknown as typeof fetch;
      const onUnauthorized = vi.fn();
      const onElevatedRejected = vi.fn(() => {
        elevated.value = null;
      });
      const api = createApi({
        baseUrl: 'http://ca.test',
        getToken: () => 'NORMAL',
        getElevatedToken: () => elevated.value,
        onUnauthorized,
        onElevatedRejected,
        fetchImpl,
      });
      return { api, calls, onUnauthorized, onElevatedRejected };
    }

    it('401 thường NGAY SAU khi dùng token nâng quyền: không đăng nhập lại ngầm, bỏ token, báo rõ (gợi ý audience)', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, onUnauthorized, onElevatedRejected } = make(() => jsonRes({ error: 'token không hợp lệ' }, 401), elevated);
      const err = (await api.deleteServer('s1').catch((e: unknown) => e)) as ApiError;
      expect(err).toBeInstanceOf(ApiError);
      expect(err.status).toBe(401);
      expect(err.usedElevatedToken).toBe(true);
      expect(err.message).toContain('sshtrust-ca');
      expect(err.message).toContain('mapper');
      expect(err.message).toContain('token không hợp lệ');
      expect(err.message).not.toContain('Vui lòng đăng nhập lại');
      expect(onUnauthorized).not.toHaveBeenCalled();
      expect(onElevatedRejected).toHaveBeenCalledOnce();
      expect(elevated.value).toBeNull();
    });

    it('401 thường với lý do khác: vẫn không đăng nhập lại, thông điệp CA kèm gợi ý chung', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, onUnauthorized } = make(() => jsonRes({ error: 'token hết hạn' }, 401), elevated);
      const err = (await api.createInstallSession('s1').catch((e: unknown) => e)) as ApiError;
      expect(err.message).toContain('token hết hạn');
      expect(err.message).not.toContain('mapper');
      expect(onUnauthorized).not.toHaveBeenCalled();
    });

    it('401 với token THƯỜNG vẫn đăng nhập lại như cũ (kể cả khi đang giữ token nâng quyền)', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, onUnauthorized, onElevatedRejected } = make(() => jsonRes({ error: 'token không hợp lệ' }, 401), elevated);
      const err = (await api.listServers().catch((e: unknown) => e)) as ApiError;
      expect(err.usedElevatedToken).toBeUndefined();
      expect(onUnauthorized).toHaveBeenCalledOnce();
      expect(onElevatedRejected).not.toHaveBeenCalled();
    });

    it('401 reauth_required trên token nâng quyền vẫn là luồng đăng nhập lại có hỏi, không bỏ token', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, onUnauthorized, onElevatedRejected } = make(
        () => jsonRes({ error: 'cũ', code: 'reauth_required', max_age_seconds: 300, elevated: true }, 401),
        elevated,
      );
      await expect(api.deleteServer('s1')).rejects.toMatchObject({ code: 'reauth_required', elevated: true });
      expect(onUnauthorized).not.toHaveBeenCalled();
      expect(onElevatedRejected).not.toHaveBeenCalled();
    });

    it('403 keycloak_forbidden với token thường + đang có token nâng quyền: thử lại một lần bằng token nâng quyền', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, calls } = make(
        (auth) => (auth === 'Bearer ELEV' ? jsonRes([{ username: 'kien' }]) : jsonRes({ error: 'thiếu view-users', code: 'keycloak_forbidden' }, 403)),
        elevated,
      );
      const r = await api.searchDirectoryUsers('ki', 10);
      expect(r).toEqual([{ username: 'kien' }]);
      expect(calls.map(authOf)).toEqual(['Bearer NORMAL', 'Bearer ELEV']);
      // Các lần sau dùng thẳng token nâng quyền, không chịu thêm một lần 403.
      await api.searchDirectoryUsers('kie', 10);
      await api.searchDirectoryUsers('kien', 10);
      expect(calls.slice(2).map(authOf)).toEqual(['Bearer ELEV', 'Bearer ELEV']);
    });

    it('token nâng quyền hết hạn/bị bỏ: quay về token thường, lỗi 403 mang usedElevatedToken=false (hiện nút)', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, calls } = make(
        (auth) => (auth === 'Bearer ELEV' ? jsonRes([]) : jsonRes({ error: 'thiếu view-users', code: 'keycloak_forbidden' }, 403)),
        elevated,
      );
      await api.searchDirectoryUsers('ki');
      elevated.value = null;
      const err = (await api.searchDirectoryUsers('kie').catch((e: unknown) => e)) as ApiError;
      expect(err).toMatchObject({ status: 403, code: 'keycloak_forbidden' });
      expect(err.usedElevatedToken).toBeUndefined();
      expect(calls.slice(-1).map(authOf)).toEqual(['Bearer NORMAL']);
    });

    it('chưa có token nâng quyền: 403 keycloak_forbidden ném thẳng, không thử lại', async () => {
      const elevated = { value: null as string | null };
      const { api, calls, onUnauthorized } = make(() => jsonRes({ error: 'thiếu', code: 'keycloak_forbidden' }, 403), elevated);
      await expect(api.searchDirectoryUsers('ki')).rejects.toMatchObject({ status: 403, code: 'keycloak_forbidden' });
      expect(calls).toHaveLength(1);
      expect(onUnauthorized).not.toHaveBeenCalled();
    });

    it('token nâng quyền cũng 403 keycloak_forbidden: ném lỗi mang usedElevatedToken (không đề nghị đăng nhập lại)', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, calls } = make(() => jsonRes({ error: 'thiếu', code: 'keycloak_forbidden' }, 403), elevated);
      const err = (await api.searchDirectoryUsers('ki').catch((e: unknown) => e)) as ApiError;
      expect(err.usedElevatedToken).toBe(true);
      expect(calls.map(authOf)).toEqual(['Bearer NORMAL', 'Bearer ELEV']);
      // Không ghi nhớ route: lần sau lại bắt đầu bằng token thường.
      await api.searchDirectoryUsers('kie').catch(() => undefined);
      expect(authOf(calls[2]!)).toBe('Bearer NORMAL');
    });

    it('token nâng quyền bị CA từ chối 401 ở lần thử lại: bỏ token, không đăng nhập lại ngầm', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, onUnauthorized, onElevatedRejected } = make(
        (auth) => (auth === 'Bearer ELEV' ? jsonRes({ error: 'token không hợp lệ' }, 401) : jsonRes({ error: 'thiếu', code: 'keycloak_forbidden' }, 403)),
        elevated,
      );
      const err = (await api.searchDirectoryUsers('ki').catch((e: unknown) => e)) as ApiError;
      expect(err.status).toBe(401);
      expect(err.message).toContain('audience');
      expect(onUnauthorized).not.toHaveBeenCalled();
      expect(onElevatedRejected).toHaveBeenCalledOnce();
    });

    it('chỉ thử lại ở /v1/admin/*: /v1/devices/{id}/revoke không dùng token nâng quyền', async () => {
      const elevated = { value: 'ELEV' as string | null };
      const { api, calls } = make(() => jsonRes({ error: 'thiếu', code: 'keycloak_forbidden' }, 403), elevated);
      await expect(api.revokeDevice('d1')).rejects.toMatchObject({ status: 403 });
      expect(calls).toHaveLength(1);
    });
  });
});

describe('grants: phân trang và chủ thể thiết bị', () => {
  const grant = (id: string) => ({ id, server_id: 's', server: 'srv', account: 'a', principal: 'srv:a', subject_type: 'device', subject: 'd'.repeat(32), expired: false, reason: '', created_by: 'x', created_at: '' });

  it('listGrantsPage: gửi limit/cursor/bộ lọc, đọc X-Next-Cursor và X-Total-Count', async () => {
    const { api, calls } = setup(() => jsonRes([grant('1'), grant('2')], 200, { 'X-Next-Cursor': 'cur123', 'X-Total-Count': '57' }));
    const page = await api.listGrantsPage({ subject_type: 'device', subject: 'd'.repeat(32) }, { limit: 25, cursor: 'prev' });
    expect(page.items.map((g) => g.id)).toEqual(['1', '2']);
    expect(page.nextCursor).toBe('cur123');
    expect(page.total).toBe(57);
    const u = new URL(calls[0]!.url);
    expect(u.pathname).toBe('/v1/admin/grants');
    expect(u.searchParams.get('subject_type')).toBe('device');
    expect(u.searchParams.get('subject')).toBe('d'.repeat(32));
    expect(u.searchParams.get('limit')).toBe('25');
    expect(u.searchParams.get('cursor')).toBe('prev');
    expect(calls[0]!.init.method).toBe('GET');
    expect((calls[0]!.init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
  });

  it('listGrantsPage: trang cuối không có X-Next-Cursor; trang đầu không gửi cursor', async () => {
    const { api, calls } = setup(() => jsonRes([grant('1')], 200, { 'X-Total-Count': '1' }));
    const page = await api.listGrantsPage({}, { limit: 50 });
    expect(page.nextCursor).toBeUndefined();
    expect(page.total).toBe(1);
    const u = new URL(calls[0]!.url);
    expect(u.searchParams.has('cursor')).toBe(false);
    expect(u.searchParams.has('subject_type')).toBe(false);
    expect(u.searchParams.get('limit')).toBe('50');
  });

  it('listGrantsPage: thiếu header (CORS không expose) => không có total/nextCursor, vẫn có items', async () => {
    const { api } = setup(() => jsonRes([grant('1')]));
    const page = await api.listGrantsPage({}, { limit: 25 });
    expect(page).toEqual({ items: [grant('1')] });
  });

  it('listGrantsPage: thân không phải mảng => lỗi dữ liệu không hợp lệ; 400 của CA giữ thông điệp', async () => {
    const bad = setup(() => jsonRes({ nope: 1 }));
    await expect(bad.api.listGrantsPage({}, { limit: 25 })).rejects.toMatchObject({ message: 'CA trả dữ liệu không hợp lệ.' });
    const { api } = setup(() => jsonRes({ error: 'cursor không hợp lệ' }, 400));
    await expect(api.listGrantsPage({}, { limit: 25, cursor: 'x' })).rejects.toMatchObject({ status: 400, message: 'cursor không hợp lệ' });
  });

  it('listGrants (không phân trang) không gửi limit/cursor: vẫn trả đủ cho ma trận theo server', async () => {
    const { api, calls } = setup(() => jsonRes([grant('1')]));
    await api.listGrants({ server_id: 's1' });
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/grants?server_id=s1');
  });

  it('readPageHeaders: bỏ giá trị không phải số nguyên không âm', () => {
    const h = (o: Record<string, string>) => new Headers(o);
    expect(readPageHeaders(h({ 'X-Total-Count': '0' }))).toEqual({ total: 0 });
    expect(readPageHeaders(h({ 'X-Total-Count': 'abc' }))).toEqual({});
    expect(readPageHeaders(h({ 'X-Total-Count': '-3' }))).toEqual({});
    expect(readPageHeaders(h({ 'X-Total-Count': '1.5' }))).toEqual({});
    expect(readPageHeaders(h({ 'X-Total-Count': '' }))).toEqual({});
    expect(readPageHeaders(h({ 'X-Next-Cursor': 'c' }))).toEqual({ nextCursor: 'c' });
    expect(readPageHeaders(h({}))).toEqual({});
  });

  it('createGrant thiết bị: gửi subject_type=device; 400 device_not_found và 409 device_revoked mang code', async () => {
    const { api, calls } = setup(() => jsonRes(grant('1'), 201));
    await api.createGrant({ server_id: 's', account: 'a', subject_type: 'device', subject: 'd'.repeat(32) });
    expect(JSON.parse(calls[0]!.init.body as string)).toMatchObject({ subject_type: 'device', subject: 'd'.repeat(32) });
    const nf = setup(() => jsonRes({ error: 'không có thiết bị', code: 'device_not_found' }, 400));
    await expect(nf.api.createGrant({ server_id: 's', account: 'a', subject_type: 'device', subject: 'd'.repeat(32) })).rejects.toMatchObject({
      status: 400,
      code: 'device_not_found',
    });
    const rv = setup(() => jsonRes({ error: 'đã thu hồi', code: 'device_revoked' }, 409));
    await expect(rv.api.createGrant({ server_id: 's', account: 'a', subject_type: 'device', subject: 'd'.repeat(32) })).rejects.toMatchObject({
      status: 409,
      code: 'device_revoked',
    });
  });

  it('host_allow: GET/POST/DELETE đúng đường dẫn, mã hóa pattern bằng encodeURIComponent, đúng một tham số', async () => {
    const { api, calls } = setup((_u, init) =>
      init.method === 'DELETE' ? jsonRes({ pattern: '*.prod.evg.internal', affected_servers: [] }) : jsonRes({ patterns: [], admin_patterns: 0, max_admin_patterns: 200 }),
    );
    await api.getHostAllow();
    await api.addHostAllow('*.prod.evg.internal');
    await api.removeHostAllow('*.prod.evg.internal');
    await api.removeHostAllow('a b&c=d#e/f?g');
    expect(calls[0]!.url).toBe('http://ca.test/v1/admin/host-allow');
    expect(calls[1]!.init.method).toBe('POST');
    expect(calls[1]!.init.body).toBe('{"pattern":"*.prod.evg.internal"}');
    expect(calls[2]!.url).toBe('http://ca.test/v1/admin/host-allow?pattern=%2A.prod.evg.internal');
    expect(calls[2]!.init.method).toBe('DELETE');
    expect(calls[2]!.init.body).toBeUndefined();
    const u = new URL(calls[3]!.url);
    expect([...u.searchParams.keys()]).toEqual(['pattern']);
    expect(u.searchParams.get('pattern')).toBe('a b&c=d#e/f?g');
  });

  it('host_allow: 409 mang code, 429 mang Retry-After, 401 reauth_required không gọi onUnauthorized', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'mẫu đã có', code: 'host_allow_exists' }, 409));
    await expect(api.addHostAllow('a.b')).rejects.toMatchObject({ status: 409, code: 'host_allow_exists', message: expect.stringContaining('đã có') });
    const r2 = setup(() => jsonRes({ error: 'chậm lại' }, 429, { 'Retry-After': '12' }));
    await expect(r2.api.addHostAllow('a.b')).rejects.toMatchObject({ status: 429, retryAfter: 12 });
    const r3 = setup(() => jsonRes({ error: 'x', code: 'reauth_required', max_age_seconds: 300 }, 401));
    await expect(r3.api.removeHostAllow('a.b')).rejects.toMatchObject({ status: 401, code: 'reauth_required' });
    expect(onUnauthorized).not.toHaveBeenCalled();
    expect(r3.onUnauthorized).not.toHaveBeenCalled();
  });

  it('host_allow: thêm/gỡ luôn dùng token nâng quyền khi có; xem danh sách dùng token thường', async () => {
    const calls: { url: string; auth: string | undefined }[] = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, auth: (init.headers as Record<string, string>).Authorization });
      return jsonRes({});
    }) as unknown as typeof fetch;
    const api = createApi({ baseUrl: 'http://ca.test', getToken: () => 'normal', getElevatedToken: () => 'elevated', fetchImpl });
    await api.getHostAllow();
    await api.addHostAllow('a.b');
    await api.removeHostAllow('a.b');
    expect(calls.map((c) => c.auth)).toEqual(['Bearer normal', 'Bearer elevated', 'Bearer elevated']);
  });

  it('createServer/updateServer: opts.dangerous quyết định token nâng quyền (host_allow bật)', async () => {
    const auths: (string | undefined)[] = [];
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      auths.push((init.headers as Record<string, string>).Authorization);
      return jsonRes({});
    }) as unknown as typeof fetch;
    const api = createApi({ baseUrl: 'http://ca.test', getToken: () => 'normal', getElevatedToken: () => 'elevated', fetchImpl });
    const req = { name: 's', hostname: 'h', env: 'dev' as const, node_client: 'n1' };
    await api.createServer(req);
    await api.createServer(req, { dangerous: true });
    await api.updateServer('id1', req);
    await api.updateServer('id1', req, { dangerous: true });
    expect(auths).toEqual(['Bearer normal', 'Bearer elevated', 'Bearer normal', 'Bearer elevated']);
  });
  it('nhóm server/tag: đúng phương thức, đường dẫn và thân; token nâng quyền chỉ cho thêm thành viên và thêm tag', async () => {
    const calls: { method: string; url: string; auth?: string; body?: unknown }[] = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({
        method: init.method ?? 'GET',
        url,
        auth: (init.headers as Record<string, string>).Authorization,
        body: init.body ? JSON.parse(init.body as string) : undefined,
      });
      return jsonRes({});
    }) as unknown as typeof fetch;
    const api = createApi({ baseUrl: 'http://ca.test', getToken: () => 'normal', getElevatedToken: () => 'elevated', fetchImpl });
    await api.listServerGroups();
    await api.createServerGroup({ name: 'web', server_ids: ['a'.repeat(32)] });
    await api.updateServerGroup('g1', { name: 'web2', description: '' });
    await api.deleteServerGroup('g1');
    await api.addServerGroupMembers('g1', ['s1']);
    await api.removeServerGroupMember('g1', 's1');
    await api.setServerTags('s1', ['web']); // chỉ gỡ/giữ tag
    await api.setServerTags('s1', ['web', 'db'], { dangerous: true }); // thêm tag mới
    await api.listTags();
    expect(calls.map((c) => `${c.method} ${c.url.replace('http://ca.test', '')}`)).toEqual([
      'GET /v1/admin/server-groups',
      'POST /v1/admin/server-groups',
      'PUT /v1/admin/server-groups/g1',
      'DELETE /v1/admin/server-groups/g1',
      'POST /v1/admin/server-groups/g1/members',
      'DELETE /v1/admin/server-groups/g1/members/s1',
      'PUT /v1/admin/servers/s1/tags',
      'PUT /v1/admin/servers/s1/tags',
      'GET /v1/admin/tags',
    ]);
    expect(calls[4]!.body).toEqual({ server_ids: ['s1'] });
    expect(calls[7]!.body).toEqual({ tags: ['web', 'db'] });
    expect(calls.map((c) => c.auth)).toEqual([
      'Bearer normal',
      'Bearer normal',
      'Bearer normal',
      'Bearer normal',
      'Bearer elevated',
      'Bearer normal',
      'Bearer normal',
      'Bearer elevated',
      'Bearer normal',
    ]);
  });

  it('thêm thành viên/thêm tag: 401 reauth_required mang code, không gọi onUnauthorized', async () => {
    const { api, onUnauthorized } = setup(() => jsonRes({ error: 'cần đăng nhập lại', code: 'reauth_required', max_age_seconds: 300 }, 401));
    const e1 = await api.addServerGroupMembers('g', ['s']).catch((e: unknown) => e);
    const e2 = await api.setServerTags('s', ['x'], { dangerous: true }).catch((e: unknown) => e);
    for (const e of [e1, e2]) expect(e).toMatchObject({ status: 401, code: 'reauth_required', maxAgeSeconds: 300 });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('listGrants lọc theo mục tiêu: target_type, server_group_id, tag', async () => {
    const { api, calls } = setup(() => jsonRes([]));
    await api.listGrants({ target_type: 'server_group', server_group_id: 'g'.repeat(32) });
    await api.listGrants({ target_type: 'tag', tag: 'web', subject_type: 'everyone' });
    expect(calls[0]!.url).toContain('target_type=server_group');
    expect(calls[0]!.url).toContain(`server_group_id=${'g'.repeat(32)}`);
    expect(calls[1]!.url).toContain('tag=web');
    expect(calls[1]!.url).toContain('subject_type=everyone');
  });
});
