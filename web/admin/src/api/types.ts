// Kiểu dữ liệu viết tay bám theo api/openapi.yaml (0.5.x). Đổi hợp đồng API => sửa ở đây.

export type Env = 'dev' | 'staging' | 'prod';
export type DeviceStatus = 'pending' | 'active' | 'revoked';
export type SubjectType = 'user' | 'group' | 'device';
export type AuditResult = 'ok' | 'denied' | 'error';

export interface ApiErrorBody {
  error?: string;
  /**
   * Mã máy đọc được của CA: `reauth_required` (401, kèm max_age_seconds), `keycloak_forbidden` và
   * `auth_time_missing` và `portal_token_overprivileged` (403); `device_not_found` (400) / `device_revoked` (409) khi
   * tạo grant device; `admin_attestation_disabled`, `self_attest` (403), `device_not_active`, `software_key`,
   * `platform_attested`, `not_admin_attested` (409) khi xác nhận/gỡ xác nhận phần cứng thủ công (0.5.0).
   * Không dựa vào header WWW-Authenticate (CORS không expose).
   */
  code?: string;
  max_age_seconds?: number;
  /**
   * Chỉ với reauth_required: CA đòi token của client nâng quyền (azp) + auth_time mới. (Hợp đồng đề xuất cùng CA;
   * chưa có trong openapi.yaml tại thời điểm viết.)
   */
  elevated?: boolean;
}

/** Vì sao thiết bị `attested` (0.5.0): `platform` = bằng chứng nền tảng đã xác minh; `admin` = quản trị viên xác nhận thủ công. */
export type AttestationMethod = 'none' | 'platform' | 'admin';

/** Thân của POST /v1/admin/devices/{id}/attest. */
export interface AttestRequest {
  /** 10..500 ký tự sau khi cắt khoảng trắng, một dòng, không ký tự điều khiển/định dạng ẩn (CA kiểm lại, 400). */
  note: string;
}

export interface Device {
  id: string;
  name: string;
  platform: string;
  key_protection: string;
  /**
   * Giá trị HIỆU LỰC lúc trả lời (0.5.0): true khi method=platform, hoặc method=admin VÀ CA đang bật
   * policy.admin_attestation. method=admin mà attested=false => CA đang tắt xác nhận thủ công (xác nhận bị bỏ qua).
   */
  attested: boolean;
  /** 0.5.0; CA cũ không trả (khi đó chỉ đọc `attested`). */
  attestation_method?: AttestationMethod;
  /** Chỉ khi attestation_method=admin: sub Keycloak của quản trị viên xác nhận. */
  attested_by?: string;
  /** Chỉ khi attestation_method=admin. */
  attested_at?: string;
  /** Chỉ endpoint admin, chỉ khi attestation_method=admin; không bao giờ trả cho chủ thiết bị. */
  attestation_note?: string;
  status: DeviceStatus;
  created_at: string;
  last_seen_at?: string;
  /** Chỉ endpoint admin: vân tay SHA-256 của khóa thiết bị (`SHA256:...`), để đối chiếu trước khi xác nhận. */
  device_fingerprint?: string;
  /** Chỉ endpoint admin, khi thiết bị khai lúc enroll: serial do client khai, CA KHÔNG kiểm chứng. */
  serial?: string;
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
  /** Chỉ POST: CA tự tạo client Keycloak (cần node_client khác rỗng). PUT không bao giờ gửi. */
  provision_node_client?: boolean;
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

/** POST /v1/admin/servers 201: node_client_secret chỉ có khi provision_node_client=true, hiện MỘT lần. */
export interface ServerCreateResponse extends Server {
  node_client_secret?: string;
}

export interface ServerDeleteResponse {
  revoked_certs: number;
  node_client_removed: boolean;
  node_client_note?: string;
}

export interface Features {
  node_client_provisioning: boolean;
  /** Origin công khai của CA phục vụ /install.sh; vắng khi CA tắt cài node. */
  public_url?: string;
  /** true khi CA cho phép tự tạo client Keycloak và có public_url: dùng được lệnh cài một dòng (install-sessions). */
  install_sessions?: boolean;
  /**
   * true khi CA cho phép tra cứu người dùng Keycloak: GET /v1/admin/directory/users dùng được và POST /v1/admin/grants
   * (subject_type=user) chỉ nhận username có thật, đang bật trên Keycloak. false/vắng: ô nhập username tự do.
   */
  user_directory?: boolean;
  /**
   * Thời gian tối đa (giây) kể từ lần đăng nhập mà thao tác nguy hiểm (tạo server có tự tạo client, đổi
   * node_client, xóa server, tạo phiên cài, tạo lại secret của node, tạo quyền) còn được CA chấp nhận; quá hạn =>
   * 401 reauth_required.
   * Vắng/0: portal không kiểm tra trước (CA vẫn quyết định).
   */
  reauth_max_age_seconds?: number;
  /**
   * 0.5.0 (CA cũ không trả => coi là false): policy.admin_attestation bật. false => ẩn nút xác nhận phần cứng thủ công
   * (POST trả 403 admin_attestation_disabled); vẫn cho gỡ (DELETE luôn dùng được).
   */
  admin_attestation?: boolean;
}

/** GET /v1/admin/directory/users: người dùng Keycloak đang bật (Keycloak, bằng chính token của admin đang đăng nhập). */
export interface DirectoryUser {
  username: string;
  display_name?: string;
  email?: string;
}

/**
 * POST /v1/admin/servers/{id}/install-sessions 201. Chứa token dùng một lần trong `command`/`install_url`
 * (no-store): chỉ giữ trong bộ nhớ của component, không lưu storage/URL/log.
 */
export interface InstallSession {
  command: string;
  install_url: string;
  expires_at: string;
  ttl_seconds: number;
}

/**
 * POST /v1/admin/servers/{id}/node-client/rotate-secret 200 (no-store): secret MỚI của client node, trả duy nhất
 * một lần. Chỉ giữ trong bộ nhớ của component; không lưu storage/URL/log.
 */
export interface NodeClientSecretResponse {
  node_client: string;
  node_client_secret: string;
  /** Số phiên cài chưa dùng bị hủy (chúng mang secret cũ). */
  cancelled_install_sessions: number;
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
  /** Chỉ grant device: username chủ thiết bị. Vắng với user/group hoặc khi không còn bản ghi thiết bị. */
  device_owner?: string;
  /** Chỉ grant device: tên thiết bị do client đặt lúc đăng ký. */
  device_name?: string;
  /** Chỉ grant device: trạng thái hiện tại của thiết bị (chỉ `active` mới được cấp cert). */
  device_status?: DeviceStatus;
}

/** Một trang của GET /v1/admin/grants?limit=...: `total` đọc từ X-Total-Count, `nextCursor` từ X-Next-Cursor. */
export interface GrantPage {
  items: Grant[];
  /** Vắng khi đây là trang cuối. */
  nextCursor?: string;
  /** Tổng số grant khớp bộ lọc (mọi trang); vắng nếu trình duyệt không đọc được header. */
  total?: number;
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
  /** `user`: cấp trực tiếp cho username; `device`: cấp cho một thiết bị của username (kèm `device_id`). */
  via: 'user' | 'device';
  /** Chỉ via=device: ID thiết bị được cấp. */
  device_id?: string;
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
