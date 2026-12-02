import { describe, expect, it } from 'vitest';
import { ENVS, envInfo } from './envInfo';

describe('mô tả môi trường', () => {
  it('đủ dev, staging, prod và khóa khớp env', () => {
    expect(ENVS).toEqual(['dev', 'staging', 'prod']);
    for (const e of ENVS) {
      expect(envInfo(e).env).toBe(e);
      expect(envInfo(e).rules.length).toBeGreaterThan(0);
    }
  });
  it('chỉ prod là nhạy cảm (khớp internal/policy)', () => {
    expect(ENVS.filter((e) => envInfo(e).sensitive)).toEqual(['prod']);
  });
});
