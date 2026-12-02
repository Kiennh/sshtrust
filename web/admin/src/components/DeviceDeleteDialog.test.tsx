import { renderToStaticMarkup } from 'react-dom/server';
import { describe, it, vi } from 'vitest';
import type { Device } from '../api/types';
import { expectInertValue, HOSTILE_VALUES } from '../test/rendered';
import { DeleteDeviceDialog } from './DeviceDeleteDialog';

const fakeApi = vi.hoisted(() => ({ deleteDevice: vi.fn() }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ api: fakeApi, getAuthTime: () => undefined, reauthenticate: () => undefined, elevatedEnabled: false, hasValidElevated: () => false, elevate: () => undefined }),
}));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: {}, loading: false, reload: () => undefined }) }));

const base = { id: 'dev-1', name: 'mac-alice', owner_username: 'alice', platform: 'macos', status: 'active', key_protection: 'secure_enclave', attested: false } as unknown as Device;

describe('DeleteDeviceDialog: tên/chủ/ID do người dùng nhập không thành markup', () => {
  it.each(HOSTILE_VALUES)('tên, chủ và ID %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<DeleteDeviceDialog device={{ ...base, name: v, owner_username: v, id: v }} onClose={() => undefined} />), hostile);
  });
});
