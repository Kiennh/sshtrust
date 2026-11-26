// Kiểu dữ liệu viết tay bám theo api/openapi.yaml (0.2.0). Đổi hợp đồng API => sửa ở đây.

export type Env = 'dev' | 'staging' | 'prod';
export type DeviceStatus = 'pending' | 'active' | 'revoked';
export type SubjectType = 'user' | 'group';
export type AuditResult = 'ok' | 'denied' | 'error';

export interface ApiErrorBody {
  error?: string;
}

export interface Device {
  id: string;
  name: string;
  platform: string;
  key_protection: string;
  attested: boolean;
  status: DeviceStatus;
  created_at: string;
  last_seen_at?: string;
  owner_username?: string;
  owner_sub?: string;
}

export interface ServerRequest {
  name: string;
  hostname: string;
  port?: number;
  env: Env;
  description?: string;
  accounts?: string[];
  node_client?: string;
}

export interface Server {
  id: string;
  name: string;
  hostname: string;
  port: number;
  env: Env;
  description: string;
  accounts: string[];
  node_client: string;
  created_at: string;
  updated_at: string;
}

export interface ServerUpdateResponse {
  server: Server;
  removed_accounts: string[];
  revoked_certs: number;
}

export interface RevocationResponse {
  revoked_certs: number;
}

export interface GrantRequest {
  server_id: string;
  account: string;
  subject_type: SubjectType;
  subject: string;
  expires_at?: string;
  reason?: string;
}

export interface Grant {
  id: string;
  server_id: string;
  server: string;
  account: string;
  principal: string;
  subject_type: SubjectType;
  subject: string;
  expires_at?: string;
  expired: boolean;
  reason: string;
  created_by: string;
  created_at: string;
}

export interface UserSummary {
  username: string;
  sub: string;
  devices: number;
  active_devices: number;
  last_seen_at: string;
}

export interface UserGrant {
  grant_id: string;
  server_id: string;
  server: string;
  hostname: string;
  port: number;
  env: string;
  account: string;
  principal: string;
  via: 'user';
  expires_at?: string;
  expired: boolean;
  sensitive: boolean;
  hardware_key_required: boolean;
}

export interface CertRecord {
  serial: string;
  key_id: string;
  device_id: string;
  principals: string[];
  valid_after: string;
  valid_until: string;
  revoked: boolean;
  user?: string;
  owner_sub?: string;
  remote_addr?: string;
  created_at?: string;
}

export interface UserAccess {
  username: string;
  subs: string[];
  grants: UserGrant[];
  live_certs: CertRecord[];
}

export interface CertPage {
  certs: CertRecord[];
  next_cursor?: string;
}

export interface AuditEvent {
  id: number;
  at: string;
  source: string;
  action: string;
  result: AuditResult;
  actor_sub: string;
  actor_username: string;
  target_type: string;
  target_id: string;
  user: string;
  user_sub: string;
  server: string;
  account: string;
  device_id: string;
  serial?: string;
  remote_addr: string;
  verified?: boolean;
  detail: Record<string, unknown>;
}

export interface AuditPage {
  events: AuditEvent[];
  next_cursor?: string;
}

// ---- tham số lọc ----

export interface DeviceFilter {
  status?: DeviceStatus | '';
  owner?: string;
}

export interface GrantFilter {
  server_id?: string;
  subject_type?: SubjectType | '';
  subject?: string;
}

export interface CertFilter {
  user?: string;
  server?: string;
  active?: boolean;
}

export interface AuditFilter {
  user?: string;
  actor?: string;
  action?: string[];
  server?: string;
  account?: string;
  device_id?: string;
  serial?: string;
  result?: AuditResult | '';
  source?: string;
  from?: string;
  to?: string;
}
