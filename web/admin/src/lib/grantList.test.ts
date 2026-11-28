import { describe, expect, it } from 'vitest';
import {
  countExpired,
  describePage,
  formatTarget,
  normalizeSubject,
  pageRange,
  pagerCursor,
  pagerFor,
  pagerIndex,
  pagerKey,
  pagerNext,
  pagerPrev,
  pagerStart,
  parseTypeParam,
  subjectFilter,
  subjectParams,
} from './grantList';
import type { Grant } from '../api/types';

describe('parseTypeParam', () => {
  it('nhận user/group/device, thiếu/sai = tất cả', () => {
    expect(parseTypeParam('user', null)).toBe('user');
    expect(parseTypeParam('group', null)).toBe('group');
    expect(parseTypeParam('role', null)).toBe('role');
    expect(parseTypeParam('device', null)).toBe('device');
    expect(parseTypeParam(null, null)).toBe('');
    expect(parseTypeParam('admin', null)).toBe('');
  });
  it('có subject mà thiếu/sai type (link cũ) = user; type hợp lệ được giữ', () => {
    expect(parseTypeParam(null, 'alice')).toBe('user');
    expect(parseTypeParam('lạ', 'alice')).toBe('user');
    expect(parseTypeParam('device', 'a'.repeat(32))).toBe('device');
  });
});

describe('subjectFilter / subjectParams', () => {
  it('không gửi subject_type/subject khi để trống', () => {
    expect(subjectFilter('', '')).toEqual({});
    expect(subjectFilter('', 'bỏ qua')).toEqual({});
    expect(subjectFilter('group', '')).toEqual({ subject_type: 'group' });
    expect(subjectFilter('role', 'ssh-ops')).toEqual({ subject_type: 'role', subject: 'ssh-ops' });
    expect(subjectFilter('device', 'a'.repeat(32))).toEqual({ subject_type: 'device', subject: 'a'.repeat(32) });
  });
  it('query string của tab', () => {
    expect(subjectParams('', '')).toEqual({ view: 'subject' });
    expect(subjectParams('user', 'alice')).toEqual({ view: 'subject', type: 'user', subject: 'alice' });
    expect(subjectParams('device', '')).toEqual({ view: 'subject', type: 'device' });
    expect(subjectParams('', 'x')).toEqual({ view: 'subject' });
  });
});

describe('normalizeSubject', () => {
  it('device: chữ thường; loại khác chỉ bỏ khoảng trắng', () => {
    expect(normalizeSubject('device', `  ${'AB'.repeat(16)} `)).toBe('ab'.repeat(16));
    expect(normalizeSubject('user', ' Alice ')).toBe('Alice');
    expect(normalizeSubject('group', 'Dev-Team')).toBe('Dev-Team');
  });
});

describe('formatTarget', () => {
  it('{account}:{server}, ngược với principal server:account', () => {
    expect(formatTarget({ account: 'ubuntu-dev', server: 'sshd-1' })).toBe('ubuntu-dev:sshd-1');
  });
});

describe('phân trang', () => {
  it('pageRange', () => {
    expect(pageRange(0, 25, 25)).toEqual({ from: 1, to: 25 });
    expect(pageRange(2, 50, 7)).toEqual({ from: 101, to: 107 });
    expect(pageRange(0, 25, 0)).toBeNull();
  });
  it('describePage: có/không có tổng', () => {
    expect(describePage({ from: 26, to: 50 }, 120)).toBe('Hiển thị 26–50 trong tổng 120 quyền.');
    expect(describePage({ from: 3, to: 3 }, 3)).toBe('Hiển thị 3 trong tổng 3 quyền.');
    expect(describePage({ from: 1, to: 25 }, undefined)).toBe('Hiển thị 1–25.');
    expect(describePage(null, 0)).toBe('0 quyền.');
    expect(describePage(null, undefined)).toBe('0 quyền.');
    expect(describePage(null, 5)).toContain('tổng 5');
  });
  it('countExpired', () => {
    expect(countExpired([{ expired: true }, { expired: false }, { expired: true }] as Grant[])).toBe(2);
  });

  it('con trỏ: Sau/Trước, trang 0 không có cursor', () => {
    let p = pagerStart('k');
    expect(pagerIndex(p)).toBe(0);
    expect(pagerCursor(p)).toBeUndefined();
    p = pagerNext(p, 'c1');
    p = pagerNext(p, 'c2');
    expect(pagerIndex(p)).toBe(2);
    expect(pagerCursor(p)).toBe('c2');
    p = pagerPrev(p);
    expect(pagerCursor(p)).toBe('c1');
    p = pagerPrev(pagerPrev(p));
    expect(pagerIndex(p)).toBe(0);
    expect(pagerPrev(p)).toBe(p);
  });
  it('trang cuối (không có nextCursor) thì Sau không đổi trạng thái', () => {
    const p = pagerNext(pagerStart('k'), 'c1');
    expect(pagerNext(p, undefined)).toBe(p);
  });
  it('đổi bộ lọc/kích thước trang => về trang đầu, không dùng lại cursor cũ', () => {
    const old = pagerNext(pagerStart(pagerKey('user', 'alice', 25)), 'c1');
    expect(pagerFor(old, pagerKey('user', 'alice', 25))).toBe(old);
    for (const k of [pagerKey('user', 'bob', 25), pagerKey('group', 'alice', 25), pagerKey('user', 'alice', 50)]) {
      const p = pagerFor(old, k);
      expect(pagerIndex(p)).toBe(0);
      expect(pagerCursor(p)).toBeUndefined();
    }
  });
});
