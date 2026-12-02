import { renderToStaticMarkup } from 'react-dom/server';
import { describe, it, vi } from 'vitest';
import type { Device } from '../api/types';
import { expectInertValue, HOSTILE_VALUES } from '../test/rendered';
import { AttestDeviceDialog, UnattestDeviceDialog } from './DeviceAttestation';

const fakeApi = vi.hoisted(() => ({ attestDevice: vi.fn(), unattestDevice: vi.fn() }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ api: fakeApi, getAuthTime: () => undefined, reauthenticate: () => undefined, elevatedEnabled: false, hasValidElevated: () => false, elevate: () => undefined }),
}));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: {}, loading: false, reload: () => undefined }) }));

const base = {
  id: 'dev-1',
  name: 'mac-alice',
  owner_username: 'alice',
  platform: 'macos',
  status: 'active',
  key_protection: 'secure_enclave',
  attested: true,
  attestation_method: 'admin',
  attested_at: '2026-11-02T03:04:05Z',
} as unknown as Device;

describe('AttestDeviceDialog: người xác nhận cũ và tên thiết bị không thành markup', () => {
  it.each(HOSTILE_VALUES)('attested_by %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<AttestDeviceDialog device={{ ...base, attested_by: v }} onClose={() => undefined} />), hostile);
  });
  it.each(HOSTILE_VALUES)('tên thiết bị %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<AttestDeviceDialog device={{ ...base, name: v, attested_by: 'sub-1' }} onClose={() => undefined} />), hostile);
  });
});

describe('UnattestDeviceDialog: tên, chủ và ID không thành markup', () => {
  it.each(HOSTILE_VALUES)('giá trị %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<UnattestDeviceDialog device={{ ...base, name: v, owner_username: v, id: v }} onClose={() => undefined} />), hostile);
  });
});
