import { renderToStaticMarkup } from 'react-dom/server';
import { describe, it, vi } from 'vitest';
import type { Grant } from '../api/types';
import { expectInertValue, HOSTILE_VALUES } from '../test/rendered';
import { GrantDeleteIntro } from './GrantsPage';

const fakeApi = vi.hoisted(() => ({ deleteGrant: vi.fn() }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ api: fakeApi, getAuthTime: () => undefined, reauthenticate: () => undefined, elevatedEnabled: false, hasValidElevated: () => false, elevate: () => undefined }),
}));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: {}, loading: false, reload: () => undefined }) }));

const grant = (v: string) =>
  ({
    id: 'gr-1',
    target_type: 'server',
    server_id: 'srv-1',
    server: v,
    account: v,
    principal: `${v}:${v}`,
    subject_type: 'user',
    subject: v,
    expired: false,
    reason: '',
    created_by: 'admin',
  }) as unknown as Grant;

describe('GrantDeleteIntro: người dùng, server và account không thành markup', () => {
  it.each(HOSTILE_VALUES)('giá trị %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<GrantDeleteIntro grant={grant(v)} />), hostile);
  });
});
