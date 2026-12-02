import type { Env } from '../api/types';
import { tKey, tKeyList } from '../i18n';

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
/** Mô tả môi trường (nhãn và quy tắc theo ngôn ngữ đang chọn). */
export function envInfo(env: Env): EnvInfo {
  return {
    env,
    sensitive: ENV_SENSITIVE[env],
    title: tKey(`envInfo.${env}.title`),
    rules: tKeyList(`envInfo.${env}.rules`),
  };
}

/** Chỉ prod là nhạy cảm (đổi cách CA cấp chứng chỉ); không phụ thuộc ngôn ngữ. */
const ENV_SENSITIVE: Record<Env, boolean> = { dev: false, staging: false, prod: true };

export const ENVS: Env[] = ['dev', 'staging', 'prod'];

/** Đổi env (mọi chiều) thu hồi mọi chứng chỉ còn hạn của các account trên server và cần đăng nhập lại (thao tác nguy hiểm). */
export function envChangeNote(): string {
  return tKey('envInfo.changeNote');
}
