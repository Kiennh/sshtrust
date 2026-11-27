import type { Env, Grant } from '../api/types';

/** Số grant tải về khi kiểm tra trước lúc duyệt (CA cho phép tới 500; đủ cho thực tế, phần còn lại chỉ báo "và M quyền khác"). */
export const PENDING_GRANTS_FETCH_LIMIT = 100;
/** Số dòng tối đa liệt kê trong hộp xác nhận. */
export const PENDING_GRANTS_SHOWN = 10;

export const PENDING_GRANTS_UNAVAILABLE =
  'Không kiểm tra được quyền cấp sẵn của thiết bị này (lỗi mạng hoặc không đủ quyền). Bạn vẫn có thể duyệt, nhưng hãy xem lại các quyền của thiết bị ở màn hình Quyền để biết thiết bị sẽ được phép vào đâu.';

export interface PendingGrantItem {
  id: string;
  /** `account:server`. */
  text: string;
  root: boolean;
  /** true chỉ khi biết server là prod; không biết env thì false. */
  prod: boolean;
}

export interface PendingGrantsSummary {
  /** Số quyền còn hiệu lực đã đếm được (chưa hết hạn). */
  active: number;
  /** Số quyền đã hết hạn trong phần đã tải (không có hiệu lực khi duyệt). */
  expired: number;
  /** Dòng liệt kê (tối đa PENDING_GRANTS_SHOWN). */
  items: PendingGrantItem[];
  /** Số quyền còn hiệu lực không liệt kê (vượt PENDING_GRANTS_SHOWN). */
  more: number;
  /** true khi CA có nhiều grant hơn phần đã tải: số liệu chỉ là phần đã kiểm tra. */
  truncated: boolean;
  /** Có quyền account root hoặc server prod (trong phần đã tải). */
  risky: boolean;
  /** Tiêu đề, luôn có. */
  headline: string;
  /** Ghi chú phụ (quyền hết hạn, phần bị cắt, ...). */
  notes: string[];
  /** Cảnh báo nổi bật root/prod; rỗng khi không có. */
  riskWarnings: string[];
}

/**
 * Dựng thông điệp "quyền cấp riêng có hiệu lực ngay khi duyệt thiết bị" (hàm thuần).
 * `grants` là các grant subject_type=device của đúng thiết bị; `total` từ X-Total-Count (nếu đọc được);
 * `envByServerId` có thể thiếu (không tra được danh sách server) => không cảnh báo prod.
 */
export function summarizePendingGrants(
  grants: readonly Grant[],
  total: number | undefined,
  envByServerId?: ReadonlyMap<string, Env>,
): PendingGrantsSummary {
  const live = grants.filter((g) => !g.expired);
  const expired = grants.length - live.length;
  const truncated = total !== undefined && total > grants.length;
  const all: PendingGrantItem[] = live.map((g) => ({
    id: g.id,
    text: `${g.account}:${g.server}`,
    root: g.account === 'root',
    prod: envByServerId?.get(g.server_id) === 'prod',
  }));
  const items = all.slice(0, PENDING_GRANTS_SHOWN);
  const more = all.length - items.length;
  const hasRoot = all.some((i) => i.root);
  const hasProd = all.some((i) => i.prod);

  const notes: string[] = [];
  if (expired > 0) notes.push(`${expired} quyền đã hết hạn nên không có hiệu lực (không tính ở trên).`);
  if (truncated) {
    notes.push(
      `Thiết bị có tổng ${total} quyền cấp riêng (kể cả đã hết hạn); chỉ kiểm tra ${grants.length} quyền đầu tiên, có thể còn quyền khác không hiện ở đây. Xem đủ ở màn hình Quyền.`,
    );
  }

  const riskWarnings: string[] = [];
  if (hasRoot) riskWarnings.push('Có quyền vào account root: quyền cao nhất trên server.');
  if (hasProd) riskWarnings.push('Có quyền vào server môi trường PROD.');

  const headline =
    all.length === 0
      ? 'Thiết bị này chưa có quyền cấp riêng nào.'
      : `Thiết bị này đã có ${truncated ? 'ít nhất ' : ''}${all.length} quyền cấp riêng, sẽ có hiệu lực ngay khi duyệt:`;

  return { active: all.length, expired, items, more, truncated, risky: hasRoot || hasProd, headline, notes, riskWarnings };
}

/** Dòng "và M quyền khác" (rỗng khi không có). */
export function moreText(more: number): string {
  return more > 0 ? `và ${more} quyền khác` : '';
}
