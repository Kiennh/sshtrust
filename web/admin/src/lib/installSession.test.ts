import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import {
  chooseInstallFlow,
  describeInstallSessionError,
  formatRemaining,
  phaseAnnouncement,
  remainingSeconds,
  sessionDeadline,
  sessionPhase,
} from './installSession';

describe('chooseInstallFlow', () => {
  it('chọn luồng theo features', () => {
    expect(chooseInstallFlow(null, true)).toBe('loading');
    expect(chooseInstallFlow({ node_client_provisioning: true, install_sessions: true }, true)).toBe('loading');
    expect(chooseInstallFlow({ node_client_provisioning: true, install_sessions: true }, false)).toBe('session');
    expect(chooseInstallFlow({ node_client_provisioning: true, install_sessions: false }, false)).toBe('manual');
    expect(chooseInstallFlow({ node_client_provisioning: true }, false)).toBe('manual');
    expect(chooseInstallFlow(null, false)).toBe('manual');
  });
});

describe('đếm ngược', () => {
  it('sessionDeadline ưu tiên ttl từ lúc nhận, rơi về expires_at', () => {
    expect(sessionDeadline({ expires_at: '2020-01-01T00:00:00Z', ttl_seconds: 900 }, 1_000)).toBe(1_000 + 900_000);
    expect(sessionDeadline({ expires_at: '2026-01-01T00:00:00Z', ttl_seconds: 0 }, 1_000)).toBe(Date.parse('2026-01-01T00:00:00Z'));
    expect(sessionDeadline({ expires_at: 'không phải ngày', ttl_seconds: 0 }, 1_000)).toBe(1_000);
  });

  it('remainingSeconds làm tròn lên và không âm', () => {
    expect(remainingSeconds(10_000, 0)).toBe(10);
    expect(remainingSeconds(10_000, 9_001)).toBe(1);
    expect(remainingSeconds(10_000, 10_000)).toBe(0);
    expect(remainingSeconds(10_000, 20_000)).toBe(0);
  });

  it('formatRemaining', () => {
    expect(formatRemaining(900)).toBe('15:00');
    expect(formatRemaining(61)).toBe('1:01');
    expect(formatRemaining(9)).toBe('0:09');
    expect(formatRemaining(0)).toBe('0:00');
    expect(formatRemaining(-5)).toBe('0:00');
    expect(formatRemaining(3600)).toBe('1:00:00');
    expect(formatRemaining(3725)).toBe('1:02:05');
  });

  it('sessionPhase và thông báo screen reader chỉ khi sắp/đã hết hạn', () => {
    expect(sessionPhase(900)).toBe('active');
    expect(sessionPhase(61)).toBe('active');
    expect(sessionPhase(60)).toBe('expiring');
    expect(sessionPhase(1)).toBe('expiring');
    expect(sessionPhase(0)).toBe('expired');
    expect(phaseAnnouncement('active')).toBe('');
    expect(phaseAnnouncement('expiring')).toContain('sắp hết hạn');
    expect(phaseAnnouncement('expired')).toContain('đã hết hạn');
  });
});

describe('describeInstallSessionError', () => {
  it('403 keycloak_forbidden nêu quyền manage-clients của tài khoản admin', () => {
    const m = describeInstallSessionError(new ApiError(403, 'CA: từ chối', undefined, { code: 'keycloak_forbidden' }));
    expect(m).toContain('manage-clients');
    expect(m).toContain('CA: từ chối');
  });

  it('409 hiển thị nguyên văn thông điệp của CA', () => {
    const msg = 'CA chưa bật cài node: cần keycloak.admin_api.';
    expect(describeInstallSessionError(new ApiError(409, msg))).toBe(msg);
  });

  it('502 báo lỗi Keycloak, kèm chi tiết của CA nếu có', () => {
    expect(describeInstallSessionError(new ApiError(502, 'Lỗi từ CA (HTTP 502).'))).toBe(
      'CA không làm việc được với Keycloak khi tạo lệnh cài. Thử lại sau ít phút.',
    );
    expect(describeInstallSessionError(new ApiError(502, 'keycloak không phản hồi'))).toContain('keycloak không phản hồi');
  });

  it('404 và lỗi khác', () => {
    expect(describeInstallSessionError(new ApiError(404, 'x'))).toContain('Không tìm thấy server');
    expect(describeInstallSessionError(new ApiError(403, 'Bạn không đủ quyền thực hiện thao tác này.'))).toContain('không đủ quyền');
    expect(describeInstallSessionError('boom')).toBe('Đã xảy ra lỗi không xác định.');
  });
});
