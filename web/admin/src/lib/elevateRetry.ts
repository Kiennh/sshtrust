import { describeElevateOutcome, type ElevateOutcome } from './elevated';

/** Nhãn nút lấy quyền nâng cao khi CA báo 403 keycloak_forbidden. */
export const ELEVATE_BUTTON_LABEL = 'Đăng nhập lấy quyền';

/**
 * Đăng nhập lấy token nâng quyền (popup) rồi CHẠY LẠI thao tác vừa lỗi. `elevate` phải được gọi ngay trong cú bấm
 * (không await gì trước) để popup không bị chặn. Trả null khi thành công (đã chạy lại), hoặc thông điệp tiếng Việt khi
 * popup bị chặn/đóng, khác tài khoản, chưa cấu hình... (khi đó KHÔNG chạy lại).
 */
export async function elevateThenRetry(
  elevate: () => Promise<ElevateOutcome>,
  retry: () => void | Promise<void>,
): Promise<string | null> {
  const msg = describeElevateOutcome(await elevate(), ELEVATE_BUTTON_LABEL);
  if (msg !== null) return msg;
  await retry();
  return null;
}
