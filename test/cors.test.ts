import { describe, expect, it } from 'vitest';
import { ids, lintFixture, lintObject } from './helpers.js';

describe('CORS rules', () => {
  it('is an error for DELETE from any origin and a warning for PUT', () => {
    const del = lintFixture('rules/S3C002/bad-delete.json').findings.find(
      (f) => f.ruleId === 'S3C002',
    );
    expect(del?.severity).toBe('error');
    expect(del?.message).toContain('lets any website send DELETE requests');
    const put = lintFixture('rules/S3C002/bad-put.json').findings.find(
      (f) => f.ruleId === 'S3C002',
    );
    expect(put?.severity).toBe('warning');
  });

  it('locates XML CORS findings', () => {
    const f = lintFixture('rules/S3C002/bad-scheme-wildcard.xml').findings.find(
      (x) => x.ruleId === 'S3C002',
    );
    expect(f).toMatchObject({
      line: 4,
      column: 5,
      path: '/CORSConfiguration/CORSRule[1]/AllowedOrigin[1]',
    });
  });

  it('hints at upper-case methods', () => {
    const f = lintFixture('rules/S3C001/bad-lowercase-method.json').findings[0];
    expect(f?.message).toContain('use "GET"');
  });

  it('accepts a single string where an array is expected but checks entries', () => {
    const r = lintObject({
      CORSRules: [{ AllowedOrigins: 'https://app.example.com', AllowedMethods: ['GET', 7] }],
    });
    expect(r.findings.map((f) => f.message)).toEqual(['AllowedMethods entries must be strings']);
  });

  it('limits the number of rules', () => {
    const rules = Array.from({ length: 101 }, () => ({
      AllowedOrigins: ['https://a.example.com'],
      AllowedMethods: ['GET'],
    }));
    expect(ids(lintObject({ CORSRules: rules }))).toEqual(['S3C001']);
  });

  it('rejects non-object rules and documents', () => {
    expect(ids(lintObject({ CORSRules: [1] }))).toEqual(['S3C001']);
    expect(ids(lintObject('x', { kind: 'cors' }))).toEqual(['S3C001']);
    expect(ids(lintObject({ CORSRules: [] }))).toEqual(['S3C001']);
  });
});
