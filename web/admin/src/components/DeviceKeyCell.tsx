import type { Device } from '../api/types';
import { adminAttestationInEffect, keyAssurance } from '../lib/deviceAttest';
import { fmtTime, shorten } from '../lib/format';
import { Badge, Icon } from './ui';

/**
 * Ô "Khóa" của thiết bị: ba/bốn trạng thái phải phân biệt được ngay (khóa phần mềm; khai phần cứng chưa xác nhận; đã
 * xác minh bằng attestation thật; quản trị viên xác nhận thủ công). Xác nhận thủ công KHÔNG dùng màu xanh hay biểu
 * tượng "đã xác minh": đó là tin vào quản trị viên, không phải bằng chứng phần cứng.
 * `adminAttestationEnabled`: features.admin_attestation (undefined = chưa biết); false => CA bỏ qua xác nhận thủ công.
 */
export function DeviceKeyCell({ device, adminAttestationEnabled }: { device: Device; adminAttestationEnabled?: boolean }) {
  const a = keyAssurance(device);
  return (
    <div data-assurance={a}>
      <span>{device.key_protection}</span>{' '}
      {a === 'software' && <Badge kind="warn">khóa phần mềm</Badge>}
      {a === 'declared' && (
        <>
          <Badge title="Thiết bị tự khai; chưa có bằng chứng hay xác nhận của quản trị viên">khai báo phần cứng, chưa xác nhận</Badge>
          <div className="text-secondary small">CA xử lý như khóa phần mềm.</div>
        </>
      )}
      {a === 'platform' && (
        <Badge kind="ok" title="Bộ xác minh attestation của CA đã kiểm bằng chứng của nền tảng">
          <Icon name="shield-check" /> đã xác minh (attestation)
        </Badge>
      )}
      {a === 'admin' && (
        <>
          <Badge kind="attest-admin" title="Quản trị viên tự kiểm ngoài hệ thống; CA không chứng minh được khóa nằm trong chip">
            quản trị viên xác nhận thủ công
          </Badge>
          <div className="text-secondary small text-break">
            {device.attested_by && (
              <>
                Bởi <code title={device.attested_by}>{shorten(device.attested_by, 13)}</code> (sub Keycloak)
              </>
            )}
            {device.attested_at && <> lúc {fmtTime(device.attested_at)}</>}
          </div>
          {device.attestation_note && <div className="small text-break">Ghi chú: {device.attestation_note}</div>}
          <div className="text-secondary small">Tin vào đánh giá của quản trị viên, chưa phải bằng chứng phần cứng.</div>
          {!adminAttestationInEffect(device, adminAttestationEnabled) && (
            <div className="text-danger small">Tính năng xác nhận thủ công đang tắt trên CA: xác nhận này bị bỏ qua, CA xử lý như khóa phần mềm.</div>
          )}
        </>
      )}
      {device.device_fingerprint && (
        <div className="text-secondary small text-break">
          Vân tay khóa: <code>{device.device_fingerprint}</code>
        </div>
      )}
      {device.serial && (
        <div className="text-secondary small text-break">
          Serial (thiết bị tự khai): <code>{device.serial}</code>
        </div>
      )}
    </div>
  );
}
