import { describe, expect, it } from 'vitest';
import { KNOWN_ERROR_CODES } from '../api/errorCodes';
import openapiSpec from '../../../../api/openapi.yaml?raw';
import { en } from './en';
import { vi as vietnamese } from './vi';

type Leaf = string | string[];

/** Làm phẳng catalog lồng nhau thành `a.b.c` => giá trị (chuỗi hoặc mảng chuỗi). */
function flatten(obj: unknown, prefix = ''): Map<string, Leaf> {
  const out = new Map<string, Leaf>();
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'string') out.set(path, v);
    else if (Array.isArray(v) && v.every((x) => typeof x === 'string')) out.set(path, v as string[]);
    else if (v && typeof v === 'object' && !Array.isArray(v)) for (const [p, leaf] of flatten(v, path)) out.set(p, leaf);
    else throw new Error(`giá trị không hợp lệ trong catalog tại ${path}`);
  }
  return out;
}

const viLeaves = flatten(vietnamese);
const enLeaves = flatten(en);

function texts(leaf: Leaf): string[] {
  return Array.isArray(leaf) ? leaf : [leaf];
}

function placeholders(leaf: Leaf): string[] {
  const names = new Set<string>();
  for (const text of texts(leaf)) for (const m of text.matchAll(/\{\{\s*([\w.]+)\s*\}\}/g)) names.add(m[1]!);
  return [...names].sort();
}

/** Enum `Error.code` trong api/openapi.yaml (nguồn sự thật của mã lỗi CA). */
function openapiErrorCodes(): string[] {
  const spec = openapiSpec;
  const schema = spec.indexOf('\n    Error:\n');
  expect(schema, 'không tìm thấy schema Error trong openapi.yaml').toBeGreaterThan(-1);
  const start = spec.indexOf('enum: [', schema);
  const end = spec.indexOf(']', start);
  return spec
    .slice(start + 'enum: ['.length, end)
    .split(',')
    .map((s) => s.replace(/\s+/g, ''))
    .filter(Boolean);
}

describe('catalog vi/en', () => {
  it('hai ngôn ngữ có cùng tập khóa', () => {
    const missingInEn = [...viLeaves.keys()].filter((k) => !enLeaves.has(k));
    const missingInVi = [...enLeaves.keys()].filter((k) => !viLeaves.has(k));
    expect({ missingInEn, missingInVi }).toEqual({ missingInEn: [], missingInVi: [] });
  });

  it('mảng có cùng độ dài ở hai ngôn ngữ', () => {
    for (const [key, leaf] of viLeaves) {
      const other = enLeaves.get(key);
      if (Array.isArray(leaf)) expect(Array.isArray(other), key).toBe(true);
      if (Array.isArray(leaf)) expect((other as string[]).length, key).toBe(leaf.length);
    }
  });

  it('mọi placeholder {{x}} trong vi xuất hiện đúng trong en (và ngược lại)', () => {
    for (const [key, leaf] of viLeaves) {
      const other = enLeaves.get(key);
      if (other === undefined) continue;
      expect(placeholders(other), key).toEqual(placeholders(leaf));
    }
  });

  it('không có ký tự điều khiển hoặc ký tự ẩn/bidi trong chuỗi', () => {
    const control = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/;
    for (const leaves of [viLeaves, enLeaves]) {
      for (const [key, leaf] of leaves) {
        for (const text of texts(leaf)) expect(control.test(text), key).toBe(false);
      }
    }
  });

  it('mọi giá trị trong catalog là chuỗi không rỗng', () => {
    for (const [key, leaf] of enLeaves) {
      for (const text of texts(leaf)) expect(text.trim().length, key).toBeGreaterThan(0);
    }
  });
});

describe('mã lỗi CA (openapi Error.code)', () => {
  const codes = openapiErrorCodes();

  it('đọc được enum đầy đủ từ openapi.yaml', () => {
    expect(codes.length).toBeGreaterThan(90);
    expect(new Set(codes).size).toBe(codes.length);
  });

  it('mỗi mã có errors.<code> ở cả vi và en', () => {
    const missingVi = codes.filter((c) => !viLeaves.has(`errors.${c}`));
    const missingEn = codes.filter((c) => !enLeaves.has(`errors.${c}`));
    expect({ missingVi, missingEn }).toEqual({ missingVi: [], missingEn: [] });
  });

  it('KNOWN_ERROR_CODES khớp đúng enum của openapi', () => {
    expect([...KNOWN_ERROR_CODES].sort()).toEqual([...codes].sort());
  });
});
