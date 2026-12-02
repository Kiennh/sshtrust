import { renderToStaticMarkup } from 'react-dom/server';
import { describe, it, vi } from 'vitest';
import type { HostAllowEntry } from '../api/types';
import { expectInertValue, HOSTILE_VALUES } from '../test/rendered';
import { HostAllowRemoveDialog } from './HostAllowRemoveDialog';

const fakeApi = vi.hoisted(() => ({ removeHostAllow: vi.fn() }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ api: fakeApi, getAuthTime: () => undefined, reauthenticate: () => undefined, elevatedEnabled: false, hasValidElevated: () => false, elevate: () => undefined }),
}));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: {}, loading: false, reload: () => undefined }) }));

const entry = (pattern: string, by: string) =>
  ({ pattern, source: 'admin', created_by_username: by, servers: 0, affected_if_removed: [] }) as unknown as HostAllowEntry;

describe('HostAllowRemoveDialog: mẫu và người thêm không thành markup', () => {
  it.each(HOSTILE_VALUES)('mẫu và người thêm %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<HostAllowRemoveDialog entry={entry(v, v)} onClose={() => undefined} />), hostile);
  });
});
