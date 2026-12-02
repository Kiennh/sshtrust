import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { ServerGroup } from '../api/types';
import { expectInertValue, HOSTILE_VALUES, parseRendered } from '../test/rendered';
import { AddMembersDialog } from './AddMembersDialog';

const fakeApi = vi.hoisted(() => ({ addServerGroupMembers: vi.fn() }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ api: fakeApi, getAuthTime: () => undefined, reauthenticate: () => undefined, elevatedEnabled: false, hasValidElevated: () => false, elevate: () => undefined }),
}));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: {}, loading: false, reload: () => undefined }) }));

const group = (name: string, grants: number) => ({ id: 'g1', name, grants, servers: [] }) as unknown as ServerGroup;

describe('AddMembersDialog: cảnh báo quyền của nhóm', () => {
  it('mẫu principal <server>:<account> hiện đúng nguyên văn', () => {
    const r = parseRendered(renderToStaticMarkup(<AddMembersDialog group={group('ops', 2)} servers={[]} onClose={() => undefined} />));
    expect(r.text).toContain('<server>:<account>');
    expect(r.text).toContain('2');
  });

  it.each(HOSTILE_VALUES)('tên nhóm %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<AddMembersDialog group={group(v, 2)} servers={[]} onClose={() => undefined} />), hostile);
  });
});
