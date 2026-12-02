import { isReauthRequired } from './apiErrors';
import i18n from '../i18n';

/** Kết quả khi người dùng hủy hoặc trang chuyển hướng: thao tác KHÔNG chạy (hoặc không chạy lại). */
export const CANCELLED = Symbol('dangerous-cancelled');

export interface ReauthFlowDeps {
  /** Portal có client nâng quyền không (VITE_OIDC_ELEVATED_CLIENT_ID). */
  elevatedEnabled: boolean;
  /** Kiểm tra trước (chỉ UX): cần lấy/đăng nhập lại trước khi gửi? */
  needsPrompt: () => Promise<boolean>;
  /**
   * Hỏi người dùng rồi lấy token nâng quyền (popup) hoặc đăng nhập lại (chuyển hướng).
   * true => đã có token mới, tiếp tục; false => hủy hoặc đang chuyển hướng.
   */
  acquire: (rejectedByServer: boolean, maxAgeSeconds?: number) => Promise<boolean>;
}

/** Thông điệp khi CA yêu cầu token nâng quyền nhưng portal chưa cấu hình client nâng quyền. */
export function elevatedNotConfiguredMessage(): string {
  return i18n.t('reauthFlow.elevatedNotConfigured');
}

/**
 * Thao tác mà UI tưởng KHÔNG nguy hiểm (chỉ gỡ tag, chỉ bớt account) nhưng CA vẫn có thể đòi đăng nhập lại (vd. tag vừa bị
 * đổi song song nên thực ra có tag mới). Gọi `call(false)` trước; nếu 401 reauth_required thì chạy `run` (luồng đăng nhập
 * lại/token nâng quyền, thử lại đúng một lần) với `call(true)`: `retry = true` => nơi gọi phải gửi token nâng quyền.
 */
export async function runWithReauthOnDemand<T>(
  run: (op: () => Promise<T>) => Promise<T | typeof CANCELLED>,
  call: (retry: boolean) => Promise<T>,
): Promise<T | typeof CANCELLED> {
  try {
    return await call(false);
  } catch (e) {
    if (!isReauthRequired(e)) throw e;
    return run(() => call(true));
  }
}

/**
 * Chạy thao tác nguy hiểm: (1) kiểm tra trước, (2) gửi, (3) nếu CA trả 401 reauth_required thì lấy token mới và thử
 * lại ĐÚNG MỘT lần (lần hai vẫn bị từ chối => ném lỗi, không lặp vô hạn). Lỗi khác ném nguyên.
 */
export async function runWithReauth<T>(op: () => Promise<T>, d: ReauthFlowDeps): Promise<T | typeof CANCELLED> {
  if (await d.needsPrompt()) {
    if (!(await d.acquire(false))) return CANCELLED;
  }
  try {
    return await op();
  } catch (e) {
    if (!isReauthRequired(e)) throw e;
    // CA đòi token nâng quyền mà portal không có client nâng quyền: đăng nhập lại cùng client không giúp được.
    if (e.elevated && !d.elevatedEnabled) throw new Error(elevatedNotConfiguredMessage());
    if (!(await d.acquire(true, e.maxAgeSeconds))) return CANCELLED;
    return await op();
  }
}
