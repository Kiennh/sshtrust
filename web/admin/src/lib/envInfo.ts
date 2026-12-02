import type { Env } from '../api/types';

export interface EnvInfo {
  env: Env;
  /** Một dòng tóm tắt cho danh sách chọn. */
  title: string;
  /** Các quy tắc chính sách CA áp cho mọi account của server ở môi trường này. */
  rules: string[];
  /** Có phải môi trường nhạy cảm (đổi cách CA cấp chứng chỉ). */
  sensitive: boolean;
}

/**
 * Mô tả môi trường. Chỉ `prod` làm CA đổi cách cấp chứng chỉ (internal/policy/access.go:
 * ServerSensitive, ServerHardwareKeyRequired); `dev` và `staging` hiện cùng chính sách,
 * khác nhau ở nhãn để lọc/hiển thị. Giữ khớp với docs/vi/admin/access-management.md mục "Môi trường".
 */
export const ENV_INFO: Record<Env, EnvInfo> = {
  dev: {
    env: 'dev',
    title: 'dev — thử nghiệm, máy phát triển',
    sensitive: false,
    rules: ['Không bắt step-up MFA (trừ account root).', 'Chứng chỉ TTL mặc định.', 'Cho phép thiết bị dùng khóa phần mềm (TTL tối đa policy.software_key_ttl).'],
  },
  staging: {
    env: 'staging',
    title: 'staging — kiểm thử trước khi lên prod',
    sensitive: false,
    rules: [
      'Hiện cùng chính sách với dev (chưa có quy tắc riêng); dùng để phân biệt và lọc.',
      'Không bắt step-up MFA (trừ account root).',
      'Cho phép thiết bị dùng khóa phần mềm (TTL tối đa policy.software_key_ttl).',
    ],
  },
  prod: {
    env: 'prod',
    title: 'prod — sản xuất, dữ liệu thật',
    sensitive: true,
    rules: [
      'Mọi account đều cần step-up MFA.',
      'Chứng chỉ TTL ngắn (policy.sensitive_ttl).',
      'Chỉ cấp cho thiết bị có khóa phần cứng đã được CA xác minh attestation (TPM / Secure Enclave); khóa phần mềm bị từ chối.',
    ],
  },
};

export const ENVS: Env[] = ['dev', 'staging', 'prod'];

/** Đổi env (mọi chiều) thu hồi mọi chứng chỉ còn hạn của các account trên server và cần đăng nhập lại (thao tác nguy hiểm). */
export const ENV_CHANGE_NOTE =
  'Đổi môi trường sẽ thu hồi mọi chứng chỉ còn hạn của các account trên server này (chứng chỉ cấp theo luật cũ không được giữ lại) và cần đăng nhập lại bằng client nâng quyền.';
