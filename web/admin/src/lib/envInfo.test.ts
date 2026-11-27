import { describe, expect, it } from 'vitest';
import { ENVS, ENV_INFO } from './envInfo';

describe('mô tả môi trường', () => {
  it('đủ dev, staging, prod và khóa khớp env', () => {
    expect(ENVS).toEqual(['dev', 'staging', 'prod']);
    for (const e of ENVS) {
      expect(ENV_INFO[e].env).toBe(e);
      expect(ENV_INFO[e].rules.length).toBeGreaterThan(0);
    }
  });
  it('chỉ prod là nhạy cảm (khớp internal/policy)', () => {
    expect(ENVS.filter((e) => ENV_INFO[e].sensitive)).toEqual(['prod']);
  });
});
