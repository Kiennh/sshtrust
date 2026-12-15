// Kiểu dữ liệu viết tay bám theo api/openapi.yaml (0.10.x). Đổi hợp đồng API => sửa ở đây.

export type Env = 'dev' | 'staging' | 'prod';
export type DeviceStatus = 'pending' | 'active' | 'revoked';
export type SubjectType = 'user' | 'group' | 'role' | 'device' | 'everyone';
/** Mục tiêu của grant (0.10.0): đúng một server, mọi server trong nhóm, hoặc mọi server mang tag. */
export type TargetType = 'server' | 'server_group' | 'tag';
export type AuditResult = 'ok' | 'denied' | 'error';

export interface ApiErrorBody {
  error?: string;
  /**
   * Mã máy đọc được của CA: `reauth_required` (401, kèm max_age_seconds), `keycloak_forbidden` và
   * `auth_time_missing` và `portal_token_overprivileged` (403); `device_not_found` (400) / `device_revoked` (409) khi
   * tạo grant device; `admin_attestation_disabled`, `self_attest` (403), `device_not_active`, `software_key`,
   * `platform_attested`, `not_admin_attested` (409) khi xác nhận/gỡ xác nhận phần cứng thủ công (0.5.0);
   * `host_allow_exists`, `host_allow_limit`, `config_managed` (409) ở /v1/admin/host-allow (0.8.0).
   * Không dựa vào header WWW-Authenticate (CORS không expose).
   */
  code?: string;
  /** Tham số bản địa hóa từ CA; client chỉ dùng giá trị để chèn vào catalog đã biết. */
  params?: Record<string, string>;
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
  /** 0.14.0; tùy chọn. Rỗng = nối thẳng hostname. PUT thay thế toàn bộ: gửi rỗng = xóa address. Không phải principal. */
  address?: string;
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
  /** 0.14.0; CA cũ không trả => coi là rỗng. Nơi client nối tới (IP/DNS, không port); rỗng = nối hostname. */
  address?: string;
  port: number;
  env: Env;
  description: string;
  accounts: string[];
  node_client: string;
  /**
   * 0.7.0; CA cũ không trả => coi là false. true: CA đã ghim sub của service account của node_client (client do CA tự tạo):
   * endpoint node chỉ nhận token có đúng sub đó.
   */
  node_client_pinned?: boolean;
  /** 0.10.0; CA cũ không trả => coi là rỗng. Chỉ đổi qua PUT /v1/admin/servers/{id}/tags. */
  tags?: string[];
  /** 0.10.0; CA cũ không trả => coi là rỗng. id các nhóm server chứa server này. */
  server_group_ids?: string[];
  created_at: string;
  updated_at: string;
}

/** Tham chiếu server gọn trong nhóm/tag (0.10.0). */
export interface ServerRef {
  id: string;
  name: string;
  env: Env;
}

/** POST/PUT /v1/admin/server-groups: `server_ids` chỉ POST (PUT gửi => 400). */
export interface ServerGroupRequest {
  name: string;
  description?: string;
  server_ids?: string[];
}

export interface ServerGroup {
  id: string;
  name: string;
  description: string;
  /** Thành viên, sắp theo tên. */
  servers: ServerRef[];
  /** Số grant nhắm nhóm này. */
  grants: number;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface ServerGroupMembersResponse {
  group: ServerGroup;
  /** id server vừa thêm (server đã là thành viên bị bỏ qua). */
  added: string[];
}

export interface ServerGroupDeleteResponse {
  deleted_grants: number;
  revoked_certs: number;
}

export interface ServerTagsResponse {
  server: Server;
  added: string[];
  removed: string[];
  revoked_certs: number;
}

export interface TagSummary {
  tag: string;
  /** Server mang tag (rỗng nếu tag chỉ có trong grant). */
  servers: ServerRef[];
  /** Số grant nhắm tag. */
  grants: number;
}

/** POST /v1/admin/servers 201: node_client_secret chỉ có khi provision_node_client=true, hiện MỘT lần. */
export interface ServerCreateResponse extends Server {
  node_client_secret?: string;
}

export interface ServerDeleteResponse {
  revoked_certs: number;
  /** (0.13.0) Host cert vừa đưa vào KRL của Host CA; vắng ở CA cũ. */
  revoked_host_certs?: number;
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
  /**
   * 0.18.0 (CA cũ không trả => coi là false): workload.enabled. false => trang Workloads/Exec profiles bị ẩn và
   * /v1/admin/workloads* trả 404 workload_disabled.
   */
  workload_access?: boolean;
  /** 0.18.0: workload.sensitive_approvals (>= 1); số phiếu cần cho mục nhạy cảm. */
  workload_sensitive_approvals?: number;
  admin_attestation?: boolean;
  /**
   * 0.7.0 (CA cũ không trả => coi là rỗng); từ 0.8.0 là danh sách HIỆU LỰC (policy.host_allow của cấu hình ∪ mẫu admin
   * thêm). Khác rỗng: node của server có node_client xin được host certificate theo hostname của server nếu khớp một mẫu;
   * gắn node_client có sẵn / đổi hostname của server có node_client là thao tác nguy hiểm (cần đăng nhập gần đây).
   */
  host_allow?: string[];
}

/** POST /v1/admin/host-allow (0.8.0). CA chuẩn hóa mẫu (chữ thường, bỏ dấu '.' cuối). */
export interface HostAllowRequest {
  pattern: string;
}

/** Server có node_client khớp một mẫu host_allow (chỉ node của server có node_client xin host certificate qua registry). */
export interface HostAllowServer {
  id: string;
  name: string;
  hostname: string;
}

export type HostAllowSource = 'config' | 'admin';

/** Một mục của GET /v1/admin/host-allow; cũng là thân 201 của POST. */
export interface HostAllowEntry {
  pattern: string;
  /** config = policy.host_allow trong file cấu hình CA (chỉ đọc); admin = thêm qua portal, gỡ được. */
  source: HostAllowSource;
  /** Chỉ source=admin. */
  created_by?: string;
  created_by_username?: string;
  created_at?: string;
  /** Có khi mẫu được phép nhưng rộng (ít hơn 3 nhãn cố định). Tiếng Việt, để hiển thị. */
  warning?: string;
  /** Số server có node_client mà hostname khớp mẫu này. */
  servers: number;
  /** Server sẽ không còn khớp mẫu hiệu lực nào nếu gỡ mẫu này. Luôn rỗng với source=config. */
  affected_if_removed: HostAllowServer[];
}

export interface HostAllowResponse {
  patterns: HostAllowEntry[];
  admin_patterns: number;
  max_admin_patterns: number;
}

/** DELETE /v1/admin/host-allow?pattern= 200. */
export interface HostAllowDeleteResponse {
  pattern: string;
  affected_servers: HostAllowServer[];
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
  /** (0.13.0) Số host cert của client này vừa đưa vào KRL của Host CA. */
  revoked_host_certs?: number;
  /** (0.13.3) true: CA không xóa được rotated secret (secret cũ có thể còn dùng trong thời gian ân hạn); admin xử lý tay. Vắng khi thành công/404/405. */
  rotated_secret_purge_failed?: boolean;
}

export interface ServerUpdateResponse {
  server: Server;
  removed_accounts: string[];
  revoked_certs: number;
  /** (0.13.0) Host cert vừa đưa vào KRL của Host CA (hostname hoặc node_client đổi); vắng ở CA cũ. */
  revoked_host_certs?: number;
}

export interface RevocationResponse {
  revoked_certs: number;
}

export interface GrantRequest {
  /** Mặc định `server` (CA cũ/client cũ). Đúng một trường mục tiêu theo loại; gửi thừa => 400. */
  target_type?: TargetType;
  /** Bắt buộc khi target_type=server (hoặc vắng). */
  server_id?: string;
  server_group_id?: string;
  tag?: string;
  account: string;
  subject_type: SubjectType;
  /** `everyone`: bỏ trống hoặc "everyone". */
  subject: string;
  expires_at?: string;
  reason?: string;
}

export interface Grant {
  id: string;
  /** 0.10.0; CA cũ không trả => `server`. */
  target_type?: TargetType;
  /** Rỗng với grant nhóm/tag. */
  server_id: string;
  /** Tên server; rỗng với grant nhóm/tag. */
  server: string;
  /** Chỉ target_type=server_group. */
  server_group_id?: string;
  /** Chỉ target_type=server_group: tên nhóm hiện tại. */
  server_group?: string;
  /** Chỉ target_type=tag. */
  tag?: string;
  account: string;
  /** Rỗng với grant nhóm/tag (principal là <server>:<account> của từng server thuộc mục tiêu). */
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
  /**
   * `user`: cấp trực tiếp cho username; `device`: cấp cho một thiết bị của username (kèm `device_id`); `role:<tên>`:
   * qua realm role Keycloak. 0.10.0: có thể kèm hậu tố `@server-group:<tên nhóm>` hoặc `@tag:<tag>` (grant nhóm/tag),
   * vd. `user@tag:web`. Là chuỗi tự do: đọc bằng `parseVia`.
   */
  via: string;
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
  target_type?: TargetType | '';
  server_group_id?: string;
  tag?: string;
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

// ---------- workload access (0.18.0) ----------
// Trường do workload tự khai (name, description, owner, reason của mục) là LỜI KHAI, không tin cậy: chỉ hiển thị
// dạng văn bản thuần đã làm sạch (lib/sanitize.ts) trong khối code. Không bao giờ đưa vào Trans hay dùng làm định dạng.

export type WorkloadStatus = 'pending' | 'active' | 'suspended' | 'rejected';
export type WorkloadKind = 'ci' | 'agent';
export type WorkloadAccessStatus = 'pending' | 'approved' | 'rejected' | 'revoked';
export type WorkloadTargetType = 'server' | 'server_group' | 'tag';

export interface WorkloadApproval {
  admin_sub: string;
  admin_name: string;
  decision: 'approve' | 'reject';
  note?: string;
  digest: string;
  self_approved: boolean;
  created_at: string;
}

export interface WorkloadAccess {
  id: string;
  /** LỜI KHAI của workload (không tin cậy). */
  name: string;
  target_type: WorkloadTargetType;
  server_id?: string;
  server_group_id?: string;
  tag?: string;
  servers: ServerRef[];
  account: string;
  profile?: string;
  profile_version?: number;
  ttl_seconds: number;
  source_cidrs: string[];
  /** Do CA tính. */
  sensitive: boolean;
  sensitive_reasons?: string[];
  expires_at?: string;
  /** LỜI KHAI của bên yêu cầu (không tin cậy). */
  reason?: string;
  status: WorkloadAccessStatus;
  approved_digest?: string;
  /** Digest nội dung hiện tại: giá trị phải gửi lại khi duyệt (chỉ endpoint admin). */
  digest?: string;
  required_approvals: number;
  requested_by: string;
  /** Gợi ý do CA sinh (văn bản do CA viết, vẫn hiển thị như chữ thường). */
  warnings?: string[];
  approvals?: WorkloadApproval[];
  created_at: string;
}

export interface Workload {
  id: string;
  /** LỜI KHAI (không tin cậy). */
  name: string;
  kind: WorkloadKind;
  /** LỜI KHAI (không tin cậy). */
  description?: string;
  /** LỜI KHAI (không tin cậy). */
  owner?: string;
  issuer: string;
  subject: string;
  /** Claim ghim (admin nhập hoặc CA lấy từ token đã xác minh). */
  claims: Record<string, string>;
  /** Claim trong danh sách trắng thấy lần gần nhất, CA đã làm sạch. */
  seen_claims: Record<string, string>;
  source_cidrs: string[];
  status: WorkloadStatus;
  origin: 'self' | 'admin';
  created_by?: string;
  review_due?: string;
  last_seen_at?: string;
  created_at: string;
  updated_at: string;
  access: WorkloadAccess[];
  /** Chỉ chi tiết admin: workload khác cùng owner hoặc subject. */
  related?: string[];
  /** Chỉ chi tiết admin. */
  enroll_ip?: string;
  pending_access: number;
}

export interface WorkloadListResponse {
  workloads: Workload[];
  next_cursor?: string;
}

export interface WorkloadFilter {
  status?: WorkloadStatus;
  kind?: WorkloadKind;
  owner?: string;
  q?: string;
  limit?: number;
}

export interface WorkloadCreateRequest {
  name: string;
  kind: WorkloadKind;
  description?: string;
  owner?: string;
  issuer: string;
  subject: string;
  claims?: Record<string, string>;
  source_cidrs?: string[];
}

export interface WorkloadAccessRequest {
  name: string;
  server?: string;
  server_group?: string;
  tag?: string;
  account: string;
  profile?: string;
  profile_version?: number;
  ttl_seconds?: number;
  source_cidrs?: string[];
  expires_in_seconds?: number;
  reason?: string;
}

/** Chỉ được thu hẹp khi duyệt; trường vắng giữ nguyên. */
export interface WorkloadNarrowing {
  ttl_seconds?: number;
  expires_at?: string;
  source_cidrs?: string[];
  server?: string;
  profile?: string;
  profile_version?: number;
}

export interface WorkloadApproveRequest {
  digest: string;
  note?: string;
  narrow?: WorkloadNarrowing;
}

export interface WorkloadApproveResponse {
  access: WorkloadAccess;
  votes: number;
  required: number;
  approved: boolean;
  workload_activated: boolean;
  self_approved: boolean;
}

/** Phản hồi của suspend và revoke-certs. */
export interface WorkloadStatusResponse {
  workload: Workload;
  revoked_certs: number;
}

export interface WorkloadDeleteResponse {
  revoked_certs: number;
}

export interface ExecParam {
  enum?: string[];
  regex?: string;
}

export interface ExecProfile {
  name: string;
  version: number;
  description?: string;
  /** null = shell tương tác. */
  argv: string[] | null;
  params: Record<string, ExecParam>;
  pty: boolean;
  max_runtime_seconds: number;
  created_by: string;
  created_at: string;
  warnings?: string[];
  /** "<workload>/<mục>" trỏ tới bản này. */
  used_by?: string[];
}

export interface ExecProfileRequest {
  description?: string;
  argv: string[] | null;
  params?: Record<string, ExecParam>;
  pty?: boolean;
  max_runtime_seconds: number;
}

export interface ExecProfilesResponse {
  profiles: ExecProfile[];
}
