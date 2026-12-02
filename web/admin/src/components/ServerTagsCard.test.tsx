import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { Server } from '../api/types';
import { expectInertValue, HOSTILE_VALUES, parseRendered } from '../test/rendered';
import { TagChangeIntro } from './ServerTagsCard';

const fakeApi = vi.hoisted(() => ({ listTags: vi.fn(() => new Promise<never>(() => undefined)), listServerGroups: vi.fn(() => new Promise<never>(() => undefined)) }));

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ api: fakeApi, getAuthTime: () => undefined, reauthenticate: () => undefined, elevatedEnabled: false, hasValidElevated: () => false, elevate: () => undefined }),
}));
vi.mock('../auth/useFeatures', () => ({ useFeatures: () => ({ features: {}, loading: false, reload: () => undefined }) }));

const server = (name: string) => ({ id: 's1', name, env: 'prod', hostname: 'web-01.example.test', tags: [] }) as unknown as Server;

describe('TagChangeIntro (hộp "Lưu tag")', () => {
  it('mẫu principal <account> hiện đúng nguyên văn, không thành thẻ', () => {
    const r = parseRendered(renderToStaticMarkup(<TagChangeIntro server={server('web-01')} diff={{ added: [], removed: ['prod'] }} />));
    expect(r.text).toContain('web-01:<account>');
    expect(r.tags).toEqual({ p: 1, ul: 1, li: 1, strong: 2, code: 2 });
  });

  it.each(HOSTILE_VALUES)('tên server và tag %j', (hostile) => {
    expectInertValue((v) => renderToStaticMarkup(<TagChangeIntro server={server(v)} diff={{ added: [v], removed: [v] }} />), hostile);
  });
});
