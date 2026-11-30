import type { Env, Server, SubjectType } from '../api/types';

export const RE_SERVER_NAME = /^[a-z0-9][a-z0-9.-]{0,62}$/;
export const RE_ACCOUNT = /^[a-z_][a-z0-9_-]{0,31}$/;
export const RE_NODE_CLIENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const RE_USER_SUBJECT = /^[a-z0-9][a-z0-9._@+-]{0,127}$/;
export const RE_GROUP_SUBJECT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const RE_ROLE_SUBJECT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
/** Realm role mặc định của Keycloak, CA cấm cấp quyền theo các tên này. */
export const FORBIDDEN_ROLES = ['offline_access', 'uma_authorization'] as const;
export const FORBIDDEN_ROLE_PREFIX = 'default-roles-';
export const RE_DEVICE_ID = /^[0-9a-f]{32}$/;

export interface ServerFormValues {
  name: string;
  hostname: string;
  /** 0.14.0: địa chỉ kết nối (IP/DNS, không port). Rỗng = nối hostname. */
  address: string;
  port: string;
  env: Env;
  description: string;
  node_client: string;
}

/**
 * Kiểm tra nhẹ address (0.14.0) phía client; CA chuẩn hóa chữ thường và trả 400 nếu sai, và CA quyết định cuối.
 * Chỉ chặn các lỗi rõ ràng: khoảng trắng, dấu phẩy, ký tự điều khiển, wildcard, dấu '-' đầu, kèm port.
 * Địa chỉ IPv6 (nhiều dấu hai chấm) không bị chặn ở đây.
 */
export function validateServerAddress(raw: string): string | null {
  const a = raw.trim();
  if (a === '') return null;
  if (a.length > 253) return 'Tối đa 253 ký tự.';
  if (/[\s,\x00-\x1f\x7f]/.test(a)) return 'Không chứa khoảng trắng, dấu phẩy hoặc ký tự điều khiển.';
  if (a.includes('*')) return 'Không nhận wildcard (*).';
  if (a.startsWith('-')) return 'Không bắt đầu bằng dấu "-".';
  if (a.split(':').length === 2) return 'Không kèm port: chỉ nhập IP hoặc tên DNS.';
  return null;
}

/** Trả map trường => lỗi tiếng Việt; rỗng = hợp lệ. `creating`: kiểm tra cả name. */
export function validateServerForm(v: ServerFormValues, creating: boolean): Record<string, string> {
  const e: Record<string, string> = {};
  if (creating && !RE_SERVER_NAME.test(v.name)) {
    e.name = 'Tên: chữ thường/số/dấu chấm/gạch ngang, bắt đầu bằng chữ hoặc số, tối đa 63 ký tự.';
  }
  const host = v.hostname.trim();
  if (!host) e.hostname = 'Bắt buộc.';
  else if (host.length > 253) e.hostname = 'Tối đa 253 ký tự.';
  else if (/[*\s]/.test(host)) e.hostname = 'Không nhận wildcard hoặc khoảng trắng.';
  const addrErr = validateServerAddress(v.address);
  if (addrErr) e.address = addrErr;
  if (v.port.trim() !== '') {
    const p = Number(v.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) e.port = 'Cổng từ 1 đến 65535.';
  }
  if (new TextEncoder().encode(v.description).length > 1000) e.description = 'Tối đa 1000 byte.';
  else if (/[\x00-\x08\x0b-\x1f\x7f]/.test(v.description)) e.description = 'Không chứa ký tự điều khiển.';
  if (v.node_client.trim() !== '' && !RE_NODE_CLIENT.test(v.node_client.trim())) {
    e.node_client = 'Client ID không hợp lệ (chữ, số, . _ -).';
  }
  return e;
}

export function validateAccount(a: string, existing: readonly string[]): string | null {
  if (!RE_ACCOUNT.test(a)) return 'Account: bắt đầu bằng chữ thường hoặc _, gồm a-z 0-9 _ -, tối đa 32 ký tự.';
  if (existing.includes(a)) return 'Account đã có.';
  if (existing.length >= 64) return 'Tối đa 64 account.';
  return null;
}

export function isForbiddenRole(name: string): boolean {
  const n = name.toLowerCase();
  return (FORBIDDEN_ROLES as readonly string[]).includes(n) || n.startsWith(FORBIDDEN_ROLE_PREFIX);
}

export function validateSubject(type: SubjectType, subject: string): string | null {
  // everyone: không có chủ thể cụ thể (CA nhận rỗng hoặc "everyone").
  if (type === 'everyone') return subject === '' || subject === 'everyone' ? null : 'Chủ thể "Mọi người dùng" không có tên cụ thể.';
  if (type === 'role') {
    if (!RE_ROLE_SUBJECT.test(subject)) {
      return 'Tên realm role: chữ/số và . _ -, bắt đầu bằng chữ hoặc số, tối đa 128 ký tự.';
    }
    if (isForbiddenRole(subject)) {
      return 'Không cấp quyền theo role mặc định của Keycloak (offline_access, uma_authorization, default-roles-*).';
    }
    return null;
  }
  const re = type === 'user' ? RE_USER_SUBJECT : type === 'device' ? RE_DEVICE_ID : RE_GROUP_SUBJECT;
  if (re.test(subject)) return null;
  if (type === 'device') return 'ID thiết bị gồm đúng 32 ký tự hex (0-9, a-f).';
  return type === 'user'
    ? 'Username: chữ thường/số và . _ @ + -, bắt đầu bằng chữ hoặc số.'
    : 'Tên nhóm: chữ/số và . _ -, bắt đầu bằng chữ hoặc số; chỉ ghi tên nhóm con ngay dưới /ssh/ (không gồm tiền tố hay dấu /).';
}

export interface GrantWarning {
  kind: 'prod' | 'root' | 'target' | 'everyone';
  text: string;
}

/** Cấp quyền vào server prod hoặc account root là nhạy cảm (khớp chính sách CA). */
export function grantWarnings(server: Pick<Server, 'env' | 'name'> | undefined, account: string): GrantWarning[] {
  const w: GrantWarning[] = [];
  if (server?.env === 'prod') {
    w.push({
      kind: 'prod',
      text: 'Server môi trường PROD: cần step-up MFA, cert TTL ngắn, và không cấp cho thiết bị dùng khóa phần mềm.',
    });
  }
  if (account === 'root') {
    w.push({
      kind: 'root',
      text: 'Account ROOT: quyền cao nhất trên server, cần step-up MFA và cert TTL ngắn.',
    });
  }
  return w;
}

/** Thân PUT từ server hiện có (PUT thay toàn bộ, name giữ nguyên). */
export function serverToRequest(s: Server, patch: Partial<Server> = {}) {
  const m = { ...s, ...patch };
  // address giữ nguyên khi đổi accounts (PUT thay thế toàn bộ: thiếu field = xóa). CA cũ không trả => rỗng.
  return {
    name: m.name,
    hostname: m.hostname,
    address: m.address ?? '',
    port: m.port,
    env: m.env,
    description: m.description,
    accounts: m.accounts,
    node_client: m.node_client,
  };
}

/** Gợi ý client ID của node từ tên server: `sshtrust-node-<tên>` với ký tự ngoài [A-Za-z0-9._-] đổi thành `-`. */
export function suggestNodeClient(name: string): string {
  const slug = name.trim().replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  return slug ? `sshtrust-node-${slug}` : '';
}
