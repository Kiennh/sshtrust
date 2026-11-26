/** Đường dẫn file secret mặc định trên server đích (root, 0600). Secret không bao giờ đi qua portal. */
export const DEFAULT_SECRET_FILE = '/etc/sshtrust/node-client-secret';

/** Ký tự được phép chèn vào lệnh shell không cần quote. */
const SAFE_VALUE = /^[A-Za-z0-9._:-]{1,253}$/;
/** URL gốc của CA: chỉ http(s) với ký tự an toàn (không query, không userinfo, không ký tự shell). */
const SAFE_URL = /^https?:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~-]+)*$/;

export interface InstallCommandInput {
  /** URL gốc của CA (cấu hình portal), có thể còn `/` cuối. */
  caUrl: string;
  /** Client Keycloak của node (`node_client` của server). */
  nodeClient: string;
  /** Tên server trong CA. */
  serverName: string;
  secretFile?: string;
}

export type InstallCommandResult =
  | { ok: true; install: string; dryRun: string; uninstall: string }
  | { ok: false; error: string };

/**
 * Dựng lệnh cài node chạy trên server SSH. Hàm thuần: giá trị nào ngoài tập ký tự an toàn
 * thì từ chối (không cố quote) để lệnh shell không bị chèn.
 */
export function buildInstallCommand(input: InstallCommandInput): InstallCommandResult {
  const nodeClient = input.nodeClient.trim();
  if (!nodeClient) {
    return { ok: false, error: 'Server chưa có node_client (client Keycloak của node). Hãy đặt node_client trước.' };
  }
  if (!SAFE_VALUE.test(nodeClient)) {
    return { ok: false, error: 'node_client chứa ký tự không an toàn cho dòng lệnh (chỉ nhận chữ, số và . _ : -).' };
  }
  if (!SAFE_VALUE.test(input.serverName)) {
    return { ok: false, error: 'Tên server chứa ký tự không an toàn cho dòng lệnh (chỉ nhận chữ, số và . _ : -).' };
  }
  const secretFile = input.secretFile ?? DEFAULT_SECRET_FILE;
  if (!/^\/[A-Za-z0-9._/-]{1,200}$/.test(secretFile) || secretFile.includes('..')) {
    return { ok: false, error: 'Đường dẫn file secret không hợp lệ.' };
  }
  const caUrl = input.caUrl.trim().replace(/\/+$/, '');
  if (!SAFE_URL.test(caUrl)) {
    return { ok: false, error: 'URL của CA (VITE_CA_URL) không hợp lệ hoặc chứa ký tự không an toàn cho dòng lệnh.' };
  }

  const fetch = `curl -fsSL ${caUrl}/install.sh`;
  const env = `SSHTRUST_CLIENT_ID=${nodeClient} SSHTRUST_SERVER=${input.serverName} SSHTRUST_CLIENT_SECRET_FILE=${secretFile}`;
  return {
    ok: true,
    install: `${fetch} | sudo ${env} bash`,
    dryRun: `${fetch} | sudo ${env} bash -s -- --dry-run`,
    uninstall: `${fetch} | sudo bash -s -- --uninstall`,
  };
}
