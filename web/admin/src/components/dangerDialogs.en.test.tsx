import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Device, Server } from '../api/types';
import i18n, { changeLanguage } from '../i18n';
import { ConfirmDialog } from './ConfirmDialog';
import { DeleteDeviceDialog } from './DeviceDeleteDialog';
import { DeleteServerDialog, RotateSecretDialog } from './ServerDangerDialogs';

// Bản en của các hộp thoại nguy hiểm: giữ nguyên mức nghiêm trọng (bg-danger), gõ lại tên trước khi xác nhận.
const fakeApi = vi.hoisted(() => ({ deleteDevice: vi.fn(), rotateNodeClientSecret: vi.fn(), deleteServer: vi.fn() }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({
    api: fakeApi,
    getAuthTime: () => undefined,
    reauthenticate: () => undefined,
    elevatedEnabled: false,
    hasValidElevated: () => false,
    elevate: () => undefined,
  }),
}));
vi.mock('../auth/useFeatures', () => ({
  useFeatures: () => ({ features: { node_client_provisioning: true }, loading: false, reload: () => undefined }),
}));

const VIETNAMESE = /[ăâđêôơưàáảãạằắẳẵặầấẩẫậèéẻẽẹềếểễệìíỉĩịòóỏõọồốổỗộờớởỡợùúủũụừứửữựỳýỷỹỵ]/i;

function render(el: ReactElement): string {
  return renderToStaticMarkup(el);
}

function expectEnglish(html: string): void {
  expect(html, 'không được có chữ Việt trong bản en').not.toMatch(VIETNAMESE);
}

const device = {
  id: 'dev-1',
  name: 'mac-alice',
  owner_username: 'alice',
  platform: 'macos',
  status: 'active',
  key_protection: 'secure_enclave',
  attested: false,
} as unknown as Device;

const server = {
  id: 'srv-1',
  name: 'web-1',
  hostname: 'web-1.example.test',
  port: 22,
  env: 'prod',
  node_client: 'node-web-1',
  tags: [],
} as unknown as Server;

beforeAll(async () => {
  await changeLanguage('en');
});

afterAll(async () => {
  await changeLanguage('vi');
});

describe('hộp thoại nguy hiểm (en)', () => {
  it('ConfirmDialog: nút xác nhận bị khóa đến khi gõ đúng chuỗi, có mức nguy hiểm', () => {
    const html = render(
      <ConfirmDialog title="Danger action" danger confirmLabel="Do it" confirmText="web-1" run={async () => undefined} onClose={() => undefined}>
        <p>Body text</p>
      </ConfirmDialog>,
    );
    expect(html).toContain('modal-status bg-danger');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*>Do it<\/button>/);
    expect(html).toContain('web-1');
    expectEnglish(html);
  });

  it('ConfirmDialog không có confirmText thì không đòi gõ lại tên', () => {
    const html = render(
      <ConfirmDialog title="Plain action" confirmLabel="Go" run={async () => undefined} onClose={() => undefined}>
        <p>Body</p>
      </ConfirmDialog>,
    );
    expect(html).not.toContain('modal-status bg-danger');
    expect(html).toMatch(/<button[^>]*class="btn btn-primary"[^>]*>Go<\/button>/);
  });

  it('DeleteDeviceDialog: nêu đối tượng, hậu quả không hoàn tác và bắt gõ lại tên thiết bị', () => {
    const html = render(<DeleteDeviceDialog device={device} onClose={() => undefined} />);
    expect(html).toContain(i18n.t('components.deleteDevice'));
    expect(html).toContain('This cannot be undone.');
    expect(html).toContain('device_deleted');
    expect(html).toContain('modal-status bg-danger');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*>Delete device permanently<\/button>/);
    expectEnglish(html);
  });

  it('RotateSecretDialog: đổi secret node client có cảnh báo và gõ lại tên server', () => {
    const html = render(<RotateSecretDialog server={server} onClose={() => undefined} />);
    expect(html).toContain('modal-status bg-danger');
    expect(html).toContain(i18n.t('pages.serverDetail.rotateTitle', { node: server.node_client }).replace(/&/g, '&amp;'));
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*>/);
    expectEnglish(html);
  });

  it('DeleteServerDialog: xoá server nêu hậu quả và gõ lại tên server để xác nhận', () => {
    const html = render(<DeleteServerDialog server={server} grantsCount={2} features={null} onClose={() => undefined} />);
    expect(html).toContain('modal-status bg-danger');
    expect(html).toContain(i18n.t('pages.serverDetail.deleteServer'));
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*>/);
    expectEnglish(html);
  });
});
