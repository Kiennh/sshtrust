import type { ParseKeys } from 'i18next';
import { Fragment, type ReactElement, type ReactNode } from 'react';
import { Trans } from 'react-i18next';

export interface SafeTransProps {
  /** Khóa catalog (kiểm tra kiểu như `t`). */
  i18nKey: ParseKeys;
  /** Số do code tính (đếm, thứ tự). Chỉ nhận số: chuỗi phải đi qua `text`. */
  values?: Record<string, number>;
  /**
   * Chuỗi có thể do người dùng/CA/thiết bị kiểm soát (tên thiết bị, serial, username, hostname, pattern, nhãn tag...).
   * Được chèn như children của React (văn bản thuần, React tự escape), KHÔNG bao giờ được đưa vào chuỗi bản dịch
   * để `Trans` phân tích thành markup. Đây là đường duy nhất để đưa chuỗi động vào `Trans`.
   */
  text?: Record<string, string>;
  /** Thẻ markup cố định trong bản dịch (strong, code, Link...). Children của chúng do code cung cấp, không phải dữ liệu. */
  components?: Record<string, ReactElement>;
}

/** Bọc một chuỗi an toàn thành children của node Trans; không tạo phần tử DOM. */
function TextSlot({ children }: { children?: ReactNode }): ReactNode {
  return children;
}

/**
 * Thay thế `Trans` trong toàn bộ portal (test ratchet trong safeTrans.test.tsx chặn import `Trans` trực tiếp).
 * Chuỗi động đi qua `text` => mỗi chuỗi được thay bằng thẻ `<txtN></txtN>` (N là chỉ số, không phụ thuộc dữ liệu)
 * và thẻ đó map tới TextSlot mang đúng chuỗi làm children. Chuỗi không bao giờ nằm trong văn bản được parse.
 */
export function SafeTrans({ i18nKey, values = {}, text = {}, components = {} }: SafeTransProps) {
  const transValues: Record<string, number | string> = { ...values };
  const transComponents: Record<string, ReactElement> = { ...components };
  Object.entries(text).forEach(([name, value], index) => {
    const tag = `txt${index}`;
    // Thẻ không tự đóng (<txt0></txt0>): với thẻ tự đóng react-i18next đặt children = null và mất chuỗi.
    transValues[name] = `<${tag}></${tag}>`;
    // react-i18next chỉ giữ children là MẢNG phần tử React (chuỗi thô hoặc một phần tử bị bỏ thành rỗng).
    transComponents[tag] = <TextSlot>{[<Fragment key="text">{value}</Fragment>]}</TextSlot>;
  });
  // Kiểu khóa đã được kiểm ở SafeTransProps; Trans không suy được kiểu khi nhận khóa tổng quát.
  return <Trans i18nKey={i18nKey as never} values={transValues} components={transComponents} />;
}
