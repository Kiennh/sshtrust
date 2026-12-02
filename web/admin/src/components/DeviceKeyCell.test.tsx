import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { Device } from '../api/types';
import { expectInertValue, HOSTILE_VALUES, parseRendered } from '../test/rendered';
import { DeviceKeyCell } from './DeviceKeyCell';

const base: Device = {
  id: 'd1',
  name: 'MacBook',
  platform: 'macos',
  key_protection: 'secure_enclave',
  attested: false,
  status: 'active',
  created_at: '2026-11-01T00:00:00Z',
};
const html = (d: Partial<Device>, enabled?: boolean) => renderToStaticMarkup(<DeviceKeyCell device={{ ...base, ...d }} adminAttestationEnabled={enabled} />);

describe('DeviceKeyCell: các trạng thái khóa', () => {
  it('khóa phần mềm', () => {
    const h = html({ key_protection: 'software' });
    expect(h).toContain('data-assurance="software"');
    expect(h).toContain('khóa phần mềm');
  });
  it('khai báo phần cứng chưa xác nhận: nói rõ CA xử lý như khóa phần mềm, không có huy hiệu xanh', () => {
    const h = html({});
    expect(h).toContain('data-assurance="declared"');
    expect(h).toContain('khai báo phần cứng, chưa xác nhận');
    expect(h).toContain('CA xử lý như khóa phần mềm');
    expect(h).not.toContain('bg-green-lt');
  });
  it('platform: đã xác minh, màu xanh và biểu tượng khiên', () => {
    const h = html({ attested: true, attestation_method: 'platform' });
    expect(h).toContain('data-assurance="platform"');
    expect(h).toContain('đã xác minh');
    expect(h).toContain('bg-green-lt');
    expect(h).toContain('ti-shield-check');
  });
  it('admin: xác nhận thủ công kèm ai/lúc nào/ghi chú; KHÔNG xanh, KHÔNG "đã xác minh", KHÔNG biểu tượng khiên', () => {
    const h = html({
      attested: true,
      attestation_method: 'admin',
      attested_by: 'sub-admin-0123456789',
      attested_at: '2026-11-02T03:04:05Z',
      attestation_note: 'đã đối chiếu inventory MDM',
    });
    expect(h).toContain('data-assurance="admin"');
    expect(h).toContain('quản trị viên xác nhận thủ công');
    expect(h).toContain('sub-admin-0123456789'.slice(0, 13)); // rút gọn, đủ trong title
    expect(h).toContain('title="sub-admin-0123456789"');
    expect(h).toContain('đã đối chiếu inventory MDM');
    expect(h).toContain('Tin vào đánh giá của quản trị viên');
    expect(h).not.toContain('bg-green-lt');
    expect(h).not.toContain('đã xác minh');
    expect(h).not.toContain('shield-check');
    expect(h).not.toContain('ti-check');
  });
  it('admin nhưng CA trả attested=false (cờ đang tắt): cảnh báo dù portal chưa biết cờ; vẫn là trạng thái admin, không xanh', () => {
    const h = html({ attested: false, attestation_method: 'admin', attested_by: 's1' }, undefined);
    expect(h).toContain('data-assurance="admin"');
    expect(h).toContain('đang tắt trên CA');
    expect(h).not.toContain('bg-green-lt');
  });
  it('vân tay và serial hiện đầy đủ (không rút gọn) khi API trả; vắng thì không hiện nhãn', () => {
    const fp = 'SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU';
    const h = html({ device_fingerprint: fp, serial: 'C02XYZ123' });
    expect(h).toContain(fp);
    expect(h).toContain('C02XYZ123');
    expect(h).toContain('thiết bị tự khai');
    const none = html({});
    expect(none).not.toContain('Vân tay khóa');
    expect(none).not.toContain('Serial');
  });
  it('ghi chú có HTML được escape', () => {
    const h = html({ attested: true, attestation_method: 'admin', attestation_note: '<img src=x onerror=alert(1)> ghi chú' });
    expect(h).not.toContain('<img');
    expect(h).toContain('&lt;img');
  });
  it('admin nhưng cờ policy tắt: cảnh báo CA bỏ qua xác nhận này; cờ bật hoặc chưa biết thì không cảnh báo', () => {
    const adm = { attested: true, attestation_method: 'admin' as const };
    expect(html(adm, false)).toContain('đang tắt trên CA');
    expect(html(adm, true)).not.toContain('đang tắt trên CA');
    expect(html(adm, undefined)).not.toContain('đang tắt trên CA');
  });
});

describe('DeviceKeyCell: giá trị do thiết bị/quản trị viên nhập không thành markup', () => {
  const admin = { attested: true, attestation_method: 'admin' as const, attested_at: '2026-11-02T03:04:05Z' };
  it.each(HOSTILE_VALUES)('serial %j', (hostile) => {
    expectInertValue((v) => html({ serial: v }), hostile);
  });
  it.each(HOSTILE_VALUES)('vân tay %j', (hostile) => {
    expectInertValue((v) => html({ device_fingerprint: v }), hostile);
  });
  it.each(HOSTILE_VALUES)('người xác nhận (sub) %j: rút gọn nhưng vẫn là văn bản, cùng số thẻ với bản an toàn', (hostile) => {
    const hot = parseRendered(html({ ...admin, attested_by: hostile }));
    const safe = parseRendered(html({ ...admin, attested_by: 'sub-safe-1' }));
    expect(hot.tags).toEqual(safe.tags);
    expect(hot.text).toContain(hostile.slice(0, 13));
  });
});
