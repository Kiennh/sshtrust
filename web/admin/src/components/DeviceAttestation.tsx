import { useState } from 'react';
import type { Device } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { describeAttestError, keyAssurance, NOTE_MAX, NOTE_MIN, submitAttest, validateAttestNote } from '../lib/deviceAttest';
import { fmtTime } from '../lib/format';
import { ConfirmDialog } from './ConfirmDialog';
import { CopyBlock } from './CopyBlock';
import { Alert, Check, ctl, Field } from './ui';

function deviceLabel(d: Device): string {
  return `${d.name} (${d.owner_username ?? 'không rõ chủ'}, ${d.platform})`;
}

/** Hộp thoại xác nhận phần cứng thủ công. Thao tác nguy hiểm: kiểm đăng nhập gần đây/token nâng quyền như duyệt thiết bị. */
export function AttestDeviceDialog({ device, onClose }: { device: Device; onClose: (done: boolean) => void }) {
  const { api } = useAuth();
  const [rawNote, setRawNote] = useState('');
  const [ack, setAck] = useState(false);
  const check = validateAttestNote(rawNote);
  const shownError = rawNote.length > 0 ? check.error ?? undefined : undefined;
  const replacing = keyAssurance(device) === 'admin';
  const len = [...check.note].length;

  return (
    <ConfirmDialog
      title="Xác nhận phần cứng thủ công"
      confirmLabel="Xác nhận: coi là khóa phần cứng"
      reauth="device-attest"
      confirmDisabled={check.error !== null || !ack}
      describeError={describeAttestError}
      run={async () => {
        await submitAttest(api, device.id, rawNote);
        return (
          <>
            Đã ghi nhận xác nhận thủ công cho thiết bị {device.name}. CA coi thiết bị này là khóa phần cứng; việc này được ghi
            vào log <code>device.attest</code> cùng ghi chú của bạn.
          </>
        );
      }}
      onClose={onClose}
    >
      <Alert kind="warn" strong>
        <strong>Đây là tin vào đánh giá của bạn.</strong> Hệ thống không chứng minh được khóa nằm trong chip. Sau khi xác nhận,
        CA coi thiết bị này là khóa phần cứng: nếu chủ thiết bị có quyền (grant) vào server <code>prod</code> và qua MFA, chứng
        chỉ trên chính khóa thiết bị có thể mang principal prod. Chỉ xác nhận khi bạn đã tự kiểm bằng cách khác (xem trực tiếp
        máy, đối chiếu inventory MDM...).
      </Alert>
      {replacing && (
        <Alert kind="warn">
          Thiết bị đã được xác nhận thủ công{device.attested_by ? <> bởi <code>{device.attested_by}</code></> : null}
          {device.attested_at ? <> lúc {fmtTime(device.attested_at)}</> : null}. Xác nhận mới sẽ thay thế xác nhận cũ (log ghi người trước).
        </Alert>
      )}
      <dl className="row mb-3">
        <dt className="col-sm-4">Thiết bị</dt>
        <dd className="col-sm-8">{deviceLabel(device)}</dd>
        <dt className="col-sm-4">Chủ thiết bị</dt>
        <dd className="col-sm-8">{device.owner_username ?? 'không rõ'}</dd>
        <dt className="col-sm-4">Loại khóa khai báo</dt>
        <dd className="col-sm-8">
          <code>{device.key_protection}</code>
        </dd>
        <dt className="col-sm-4">ID thiết bị</dt>
        <dd className="col-sm-8">
          <code className="text-break">{device.id}</code>
        </dd>
        <dt className="col-sm-4">Serial</dt>
        <dd className="col-sm-8">
          {device.serial ? (
            <>
              <code className="text-break">{device.serial}</code>
              <div className="text-secondary small">Do thiết bị tự khai lúc đăng ký, CA không kiểm chứng.</div>
            </>
          ) : (
            <span className="text-secondary">thiết bị không khai serial</span>
          )}
        </dd>
      </dl>
      {device.device_fingerprint ? (
        <CopyBlock label="Vân tay khóa thiết bị (SHA256): đối chiếu với máy thật trước khi xác nhận" text={device.device_fingerprint} />
      ) : (
        <Alert kind="warn">CA không trả vân tay khóa của thiết bị này nên không đối chiếu được ở đây; chỉ xác nhận khi đã đối chiếu bằng cách khác.</Alert>
      )}
      <Field
        label={`Ghi chú (bắt buộc, ${NOTE_MIN} đến ${NOTE_MAX} ký tự, một dòng): bạn đã kiểm khóa phần cứng bằng cách nào?`}
        error={shownError}
      >
        <input
          className={ctl(shownError)}
          value={rawNote}
          onChange={(e) => setRawNote(e.target.value)}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={shownError ? true : undefined}
          placeholder="Ví dụ: đã xem trực tiếp máy, đối chiếu inventory MDM ngày ..."
        />
        <div className="form-hint">
          {len}/{NOTE_MAX} ký tự. Ghi chú được ghi vào log và quản trị viên khác thấy; chủ thiết bị không thấy.
        </div>
      </Field>
      <Check checked={ack} onChange={setAck}>
        Tôi hiểu đây là tin vào đánh giá của tôi và chịu trách nhiệm về xác nhận này.
      </Check>
    </ConfirmDialog>
  );
}

/** Hộp thoại gỡ xác nhận thủ công: thu hồi mọi chứng chỉ còn hạn của thiết bị. Không cần đăng nhập lại. */
export function UnattestDeviceDialog({ device, onClose }: { device: Device; onClose: (done: boolean) => void }) {
  const { api } = useAuth();
  return (
    <ConfirmDialog
      title="Gỡ xác nhận phần cứng thủ công"
      danger
      confirmLabel="Gỡ xác nhận và thu hồi chứng chỉ"
      describeError={describeAttestError}
      run={async () => {
        await api.unattestDevice(device.id);
        return (
          <>
            Đã gỡ xác nhận thủ công của thiết bị {device.name}; mọi chứng chỉ còn hạn của thiết bị đã được đưa vào KRL. Thiết bị
            vẫn hoạt động nhưng lại bị coi là khóa phần mềm.
          </>
        );
      }}
      onClose={onClose}
    >
      <p>
        Gỡ xác nhận phần cứng thủ công của thiết bị <strong>{deviceLabel(device)}</strong> (ID <code>{device.id}</code>).
      </p>
      <ul>
        <li>
          <strong>Mọi chứng chỉ còn hạn của thiết bị này bị thu hồi ngay</strong> (đưa vào KRL), kể cả chứng chỉ mang principal
          prod; chủ thiết bị phải xin chứng chỉ mới.
        </li>
        <li>Thiết bị quay về khóa phần mềm: không được cấp principal prod. Thiết bị không bị thu hồi; muốn cắt mọi quyền thì dùng "Thu hồi".</li>
      </ul>
    </ConfirmDialog>
  );
}
