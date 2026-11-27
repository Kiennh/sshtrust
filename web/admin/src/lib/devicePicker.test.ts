import { describe, expect, it } from 'vitest';
import type { Device } from '../api/types';
import { asDeviceId, deviceSelectionError, filterDevices, isGrantableDevice } from './devicePicker';

const d = (id: string, name: string, owner: string, status: Device['status']): Device => ({
  id,
  name,
  platform: 'linux',
  key_protection: 'software',
  attested: false,
  status,
  created_at: '',
  owner_username: owner,
});
const A = 'a'.repeat(32);
const B = 'b'.repeat(32);
const C = 'c'.repeat(32);
const D = 'd'.repeat(32);
const devices = [d(A, 'laptop-alice', 'alice', 'revoked'), d(B, 'phone', 'bob', 'pending'), d(C, 'laptop-bob', 'bob', 'active'), d(D, 'desk', 'alice', 'active')];

describe('filterDevices', () => {
  it('rỗng = tất cả; active trước pending trước revoked, rồi chủ, tên', () => {
    expect(filterDevices(devices, '').map((x) => x.id)).toEqual([D, C, B, A]);
  });
  it('khớp chủ, tên hoặc ID, không phân biệt hoa thường', () => {
    expect(filterDevices(devices, 'BOB').map((x) => x.id)).toEqual([C, B]);
    expect(filterDevices(devices, 'laptop').map((x) => x.id)).toEqual([C, A]);
    expect(filterDevices(devices, 'cccc').map((x) => x.id)).toEqual([C]);
    expect(filterDevices(devices, 'không có')).toEqual([]);
  });
  it('không đổi mảng gốc', () => {
    const copy = [...devices];
    filterDevices(devices, '');
    expect(devices).toEqual(copy);
  });
});

describe('isGrantableDevice', () => {
  it('chỉ revoked bị chặn; pending vẫn cấp được', () => {
    expect(isGrantableDevice({ status: 'active' })).toBe(true);
    expect(isGrantableDevice({ status: 'pending' })).toBe(true);
    expect(isGrantableDevice({ status: 'revoked' })).toBe(false);
  });
});

describe('asDeviceId', () => {
  it('nhận ID 32 hex (đưa về chữ thường), lạ => null', () => {
    expect(asDeviceId(` ${A.toUpperCase()} `)).toBe(A);
    expect(asDeviceId('abc')).toBeNull();
    expect(asDeviceId('z'.repeat(32))).toBeNull();
  });
});

describe('deviceSelectionError', () => {
  it('chưa chọn, đã thu hồi, hợp lệ, không có trong danh sách (CA kiểm tra)', () => {
    expect(deviceSelectionError('', devices)).toMatch(/Chọn/);
    expect(deviceSelectionError(A, devices)).toMatch(/thu hồi/);
    expect(deviceSelectionError(B, devices)).toBeNull();
    expect(deviceSelectionError('e'.repeat(32), devices)).toBeNull();
    expect(deviceSelectionError(A, undefined)).toBeNull();
  });
});
