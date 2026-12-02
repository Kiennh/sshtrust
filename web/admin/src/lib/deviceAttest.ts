import {
  ApiError,
  CODE_ADMIN_ATTESTATION_DISABLED,
  CODE_DEVICE_NOT_ACTIVE,
  CODE_NOT_ADMIN_ATTESTED,
  CODE_PLATFORM_ATTESTED,
  CODE_SELF_ATTEST,
  CODE_SOFTWARE_KEY,
  errorMessage,
} from '../api/client';
import type { Device, Features } from '../api/types';
import i18n from '../i18n';

// Logic thuần cho xác nhận phần cứng thủ công (api/openapi.yaml 0.5.0, docs/vi/dev/keys.md mục 3.1). Mọi kiểm tra ở đây chỉ để
// báo sớm/UX: CA mới là nơi quyết định (và kiểm lại ghi chú, trạng thái, tách nhiệm vụ).

/**
 * Bốn trạng thái khác nhau của khóa thiết bị:
 * - `software`: khai khóa phần mềm.
 * - `declared`: khai phần cứng (secure_enclave, tpm...) nhưng chưa có bằng chứng/xác nhận: CA xử lý như khóa phần mềm.
 * - `platform`: bộ xác minh attestation của CA đã kiểm bằng chứng nền tảng ("đã xác minh").
 * - `admin`: quản trị viên xác nhận thủ công (tin quản trị viên, KHÔNG phải bằng chứng phần cứng).
 */
export type KeyAssurance = 'software' | 'declared' | 'platform' | 'admin';

export function keyAssurance(d: Pick<Device, 'key_protection' | 'attested' | 'attestation_method'>): KeyAssurance {
  // Policy chỉ coi là khóa phần cứng khi attested VÀ key_protection ≠ software.
  if (d.key_protection === 'software') return 'software';
  // CA cũ (< 0.5.0) không trả attestation_method: attested=true khi đó chỉ đến từ bộ xác minh thật.
  const method = d.attestation_method ?? (d.attested ? 'platform' : 'none');
  if (method === 'platform') return 'platform';
  if (method === 'admin') return 'admin';
  return 'declared';
}

/**
 * Xác nhận thủ công của thiết bị `admin` có đang được CA tính không? Không khi cờ tắt (features.admin_attestation=false)
 * hoặc khi CA trả attested=false (giá trị hiệu lực: CA đang tắt xác nhận thủ công). Cờ chưa biết (undefined) thì tin `attested`.
 */
export function adminAttestationInEffect(d: Pick<Device, 'attested'>, flag: boolean | undefined): boolean {
  return flag !== false && d.attested;
}

/** Nút "Xác nhận phần cứng": cờ bật, thiết bị active, không phải khóa phần mềm, chưa có attestation thật. */
export function canAttest(d: Pick<Device, 'status' | 'key_protection' | 'attested' | 'attestation_method'>, features: Pick<Features, 'admin_attestation'> | null | undefined): boolean {
  if (features?.admin_attestation !== true) return false;
  if (d.status !== 'active') return false;
  const a = keyAssurance(d);
  return a === 'declared' || a === 'admin';
}

/** Nút "Gỡ xác nhận": chỉ khi đang là xác nhận thủ công (kể cả khi cờ tắt: DELETE luôn dùng được). */
export function canUnattest(d: Pick<Device, 'key_protection' | 'attested' | 'attestation_method'>): boolean {
  // Dựa vào attestation_method của CA (không suy ra từ key_protection): software + admin không xảy ra, nhưng gỡ vẫn hợp lệ.
  return d.attestation_method === 'admin';
}

/** Thiết bị của chính quản trị viên đang đăng nhập (so username; CA so sub và vẫn trả self_attest). Trả lý do hoặc null. */
export function selfAttestReason(d: Pick<Device, 'owner_username'>, currentUsername: string): string | null {
  const owner = d.owner_username?.trim().toLowerCase();
  const me = currentUsername.trim().toLowerCase();
  if (!owner || !me || owner !== me) return null;
  return i18n.t('deviceAttest.ownDevice');
}

export interface AttestActions {
  /** Hiện nút "Xác nhận phần cứng". */
  showAttest: boolean;
  /** Lý do vô hiệu nút (thiết bị của chính mình); null => bấm được. */
  attestDisabledReason: string | null;
  /** Hiện nút "Gỡ xác nhận". */
  showUnattest: boolean;
}

/** Quyết định hiển thị hai nút trên một thiết bị (dùng ở DeviceActions). */
export function attestActions(d: Device, features: Pick<Features, 'admin_attestation'> | null | undefined, currentUsername: string): AttestActions {
  const showAttest = canAttest(d, features);
  return {
    showAttest,
    attestDisabledReason: showAttest ? selfAttestReason(d, currentUsername) : null,
    showUnattest: canUnattest(d),
  };
}

export const NOTE_MIN = 10;
export const NOTE_MAX = 500;

export interface NoteCheck {
  /** Bản đã cắt khoảng trắng hai đầu: đúng giá trị sẽ gửi (CA lưu bản này). */
  note: string;
  error: string | null;
}

/**
 * Kiểm ghi chú như CA: cắt khoảng trắng hai đầu; 10..500 điểm mã Unicode, trong đó tối thiểu 10 chữ cái/chữ số; một dòng, không ký tự điều khiển (kể cả
 * xuống dòng/tab) và không ký tự định dạng ẩn (Unicode Cf: bidi, zero-width).
 */
export function validateAttestNote(raw: string): NoteCheck {
  const note = raw.trim();
  const len = [...note].length;
  if (len === 0) return { note, error: i18n.t('deviceAttest.noteRequired') };
  if (/[\p{Cc}\p{Cf}]/u.test(note)) {
    return { note, error: i18n.t('deviceAttest.noteOneLine') };
  }
  if (len < NOTE_MIN) return { note, error: i18n.t('deviceAttest.noteTooShort', { min: NOTE_MIN, len }) };
  if (len > NOTE_MAX) return { note, error: i18n.t('deviceAttest.noteTooLong', { max: NOTE_MAX, len }) };
  const meaningful = countMeaningful(note);
  if (meaningful < NOTE_MIN) {
    return { note, error: i18n.t('deviceAttest.noteNeedsMeaningful', { min: NOTE_MIN, meaningful }) };
  }
  return { note, error: null };
}

// Ký tự lấp đầy Hangul trông như trống nhưng thuộc Unicode L: CA không tính.
const FILLERS = new Set([0x115f, 0x1160, 0x3164, 0xffa0]);

/** Số chữ cái/chữ số (Unicode L/N) trừ ký tự lấp đầy; dấu kết hợp (M) và ký hiệu (S) không tính, như CA. */
function countMeaningful(note: string): number {
  let n = 0;
  for (const ch of note) {
    if (FILLERS.has(ch.codePointAt(0)!)) continue;
    if (/[\p{L}\p{N}]/u.test(ch)) n++;
  }
  return n;
}

/** Phần của Api mà hành động cần (để test không phải dựng cả client). */
export interface AttestApi {
  attestDevice: (id: string, note: string) => Promise<Device>;
  unattestDevice: (id: string) => Promise<Device>;
}

/** Kiểm ghi chú rồi gọi POST attest với bản đã cắt. Ghi chú sai => ném Error (không gửi request). */
export async function submitAttest(api: Pick<AttestApi, 'attestDevice'>, deviceId: string, rawNote: string): Promise<Device> {
  const { note, error } = validateAttestNote(rawNote);
  if (error) throw new Error(error);
  return api.attestDevice(deviceId, note);
}

/**
 * Thông điệp tiếng Việt theo mã lỗi của CA cho xác nhận/gỡ xác nhận. Trả null nếu không phải mã của tính năng này
 * (nơi gọi dùng thông điệp chuẩn). 401 `reauth_required` do `useDangerous` xử lý trước khi tới đây.
 */
export function describeAttestError(e: unknown): string | null {
  if (!(e instanceof ApiError)) return null;
  switch (e.code) {
    case CODE_ADMIN_ATTESTATION_DISABLED:
      return i18n.t('deviceAttest.disabledOnCa');
    case CODE_SELF_ATTEST:
      return i18n.t('deviceAttest.caRejectedOwn');
    case CODE_DEVICE_NOT_ACTIVE:
      return i18n.t('deviceAttest.notActive');
    case CODE_SOFTWARE_KEY:
      return i18n.t('deviceAttest.softwareKey');
    case CODE_PLATFORM_ATTESTED:
      return i18n.t('deviceAttest.platformAttested');
    case CODE_NOT_ADMIN_ATTESTED:
      return i18n.t('deviceAttest.notAdminAttested');
    default:
      break;
  }
  if (e.status === 400) return i18n.t('deviceAttest.badRequest', { message: errorMessage(e) });
  if (e.status === 404) return i18n.t('deviceAttest.notFound');
  return null;
}
