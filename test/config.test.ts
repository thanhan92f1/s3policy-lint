import { describe, expect, it } from 'vitest';
import {
  applyIgnores,
  ConfigError,
  globToRegExp,
  optionsFromConfig,
  parseConfig,
} from '../src/config.js';
import type { FileResult } from '../src/types.js';
import { lintFixture } from './helpers.js';

describe('parseConfig', () => {
  it('accepts every documented option', () => {
    const cfg = parseConfig(
      JSON.stringify({
        $schema: 'ignored',
        kind: 'policy',
        target: 'minio',
        policyType: 'bucket',
        versioning: true,
        failOn: 'error',
        rules: { S3P007: 'off', 'wildcard-action': 'error' },
        extraActions: 's3:NewAction',
        extraConditionKeys: ['aws:NewKey'],
        broadCidr: { ipv4: 16, ipv6: 48 },
        ignore: [
          { rule: '*', files: 'legacy/**', sid: 'Old', pointer: '/Statement/0', reason: 'legacy' },
        ],
      }),
    );
    expect(cfg).toEqual({
      kind: 'policy',
      target: 'minio',
      policyType: 'bucket',
      versioning: true,
      failOn: 'error',
      rules: { S3P007: 'off', 'wildcard-action': 'error' },
      extraActions: ['s3:NewAction'],
      extraConditionKeys: ['aws:NewKey'],
      broadCidr: { ipv4: 16, ipv6: 48 },
      ignore: [
        { rule: '*', files: ['legacy/**'], sid: 'Old', pointer: '/Statement/0', reason: 'legacy' },
      ],
    });
  });

  it.each([
    ['not json', 'cfg.json:'],
    ['[]', 'must be a JSON object'],
    ['{"target": "gcs"}', 'target must be one of aws, minio, ceph, r2, wasabi'],
    ['{"versioning": "yes"}', 'versioning must be true or false'],
    ['{"rules": {"S3P999": "off"}}', 'unknown rule "S3P999"'],
    ['{"rules": {"S3P001": "fatal"}}', 'rules.S3P001 must be one of'],
    ['{"rules": []}', 'rules must be an object'],
    ['{"broadCidr": {"ipv4": 40}}', 'broadCidr.ipv4 must be an integer between 0 and 32'],
    ['{"broadCidr": 8}', 'broadCidr must be an object'],
    ['{"extraActions": [1]}', 'extraActions must be a string or an array of strings'],
    ['{"ignore": {}}', 'ignore must be an array'],
    ['{"ignore": [1]}', 'ignore[0] must be an object'],
    ['{"ignore": [{"files": "x"}]}', 'ignore[0] needs a "rule"'],
    ['{"ignore": [{"rule": "nope"}]}', 'unknown rule "nope"'],
    ['{"ignore": [{"rule": 1}]}', 'ignore[0].rule must be a string'],
    ['{"ignore": [{"rule": "*", "reason": 1}]}', 'ignore[0].reason must be a string'],
    ['{"ignore": [{"rule": "*", "path": "x"}]}', 'unknown key "path"'],
    ['{"colour": true}', 'unknown option "colour"'],
  ])('rejects %s', (text, message) => {
    expect(() => parseConfig(text, 'cfg.json')).toThrow(ConfigError);
    expect(() => parseConfig(text, 'cfg.json')).toThrow(message);
  });
});

const globCases: [string, string, boolean][] = [
  ['*.json', 'a.json', true],
  ['*.json', 'dir/a.json', false],
  ['**/*.json', 'a.json', true],
  ['**/*.json', 'x/y/a.json', true],
  ['policies/**', 'policies/a/b.json', true],
  ['./policies/?.json', 'policies/a.json', true],
  ['policies/?.json', 'policies/ab.json', false],
  ['a+b.json', 'a+b.json', true],
  ['a+b.json', 'aab.json', false],
];

describe('globToRegExp', () => {
  it.each(globCases)('%s matches %s: %s', (glob, path, expected) => {
    expect(globToRegExp(glob).test(path)).toBe(expected);
  });
});

describe('applyIgnores', () => {
  function fresh(): FileResult {
    return lintFixture('rules/S3P014/bad-allow-deny.json');
  }

  it('matches by rule, file, sid and pointer', () => {
    const r = fresh();
    applyIgnores(
      r,
      [{ rule: 'S3P014', files: ['policies/*.json'], sid: 'Read', pointer: '/Statement/1' }],
      'policies/x.json',
    );
    const f = r.findings.find((x) => x.ruleId === 'S3P014');
    expect(f?.suppressed).toEqual({ reason: '' });
  });

  it('does not match other files, sids or pointers', () => {
    for (const entry of [
      { rule: 'S3P014', files: ['other/*.json'] },
      { rule: 'S3P014', sid: 'NoWrite' },
      { rule: 'S3P014', pointer: '/Statement/2' },
      { rule: 'S3P013' },
    ]) {
      const r = fresh();
      applyIgnores(r, [entry], 'policies/x.json');
      expect(
        r.findings.some((x) => x.suppressed),
        JSON.stringify(entry),
      ).toBe(false);
    }
  });

  it('supports the "*" rule wildcard', () => {
    const r = fresh();
    applyIgnores(r, [{ rule: '*', reason: 'all' }], 'x.json');
    expect(r.findings.every((x) => x.suppressed?.reason === 'all')).toBe(true);
  });
});

describe('optionsFromConfig', () => {
  it('lets explicit options win and merges lists', () => {
    const opts = optionsFromConfig(
      { target: 'minio', rules: { S3P007: 'off' }, extraActions: ['s3:A'], broadCidr: { ipv4: 4 } },
      { target: 'ceph', rules: { S3P004: 'note' }, extraActions: ['s3:B'], versioning: false },
    );
    expect(opts).toEqual({
      target: 'ceph',
      versioning: false,
      rules: { S3P007: 'off', S3P004: 'note' },
      extraActions: ['s3:A', 's3:B'],
      broadCidr: { ipv4: 4 },
    });
    expect(optionsFromConfig({})).toEqual({});
  });
});
