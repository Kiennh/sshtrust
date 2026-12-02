import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, it, vi } from 'vitest';
import type { Server } from '../api/types';
import { expectInertValue, HOSTILE_VALUES } from '../test/rendered';
import { InstallSessionCard } from './InstallSessionCard';

const fakeApi = vi.hoisted(() => ({ createInstallSession: vi.fn() }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ api: fakeApi, getAuthTime: () => undefined, reauthenticate: () => undefined, elevatedEnabled: false, hasValidElevated: () => false, elevate: () => undefined }),
}));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: { install_sessions: true }, loading: false, reload: () => undefined }) }));

const server = (v: string) =>
  ({ id: 'srv-1', name: v, hostname: v, env: 'dev', accounts: ['ops'], tags: [], node_client: 'node-x' }) as unknown as Server;

describe('InstallSessionCard: tên server và hostname không thành markup', () => {
  it.each(HOSTILE_VALUES)('tên và hostname %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(
        <MemoryRouter>
          <InstallSessionCard server={server(v)} publicUrl="https://ca.example.test" />
        </MemoryRouter>,
      ), hostile);
  });
});
