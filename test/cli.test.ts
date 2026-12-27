import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { exitCode, runCli } from '../src/cli.js';
import { RULES } from '../src/rules.js';
import { VERSION } from '../src/version.js';
import { FIXTURES } from './helpers.js';

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 's3policy-lint-'));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

async function run(args: string[], stdin = '') {
  let out = '';
  let err = '';
  const code = await runCli(args, {
    stdout: (t) => {
      out += t;
    },
    stderr: (t) => {
      err += t;
    },
    readStdin: () => Promise.resolve(stdin),
    cwd: dir,
  });
  return { code, out, err };
}

function fixture(rel: string, as: string): void {
  const target = join(dir, as);
  mkdirSync(join(target, '..'), { recursive: true });
  copyFileSync(join(FIXTURES, rel), target);
}

describe('informational flags', () => {
  it('prints help, version and the rule table', async () => {
    expect((await run(['--help'])).out).toContain('Usage: s3policy-lint');
    expect((await run(['-v'])).out).toBe(`${VERSION}\n`);
    const rules = (await run(['--list-rules'])).out;
    for (const r of RULES) expect(rules).toContain(r.id);
  });

  it('keeps VERSION in sync with package.json', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
      version: string;
    };
    expect(VERSION).toBe(pkg.version);
  });
});

const usageCases: [string[], string][] = [
  [[], 'no input files'],
  [['--bogus', 'x.json'], 'Unknown option'],
  [['--format', 'xml', 'x.json'], '--format must be one of text, json, sarif'],
  [['--target', 'gcs', 'x.json'], '--target must be one of'],
  [['--rule', 'S3P007', 'x.json'], '--rule expects'],
  [['--rule', 'S3P999=off', 'x.json'], 'unknown rule "S3P999"'],
  [['--versioned', '--unversioned', 'x.json'], 'mutually exclusive'],
  [['--config', 'a.json', '--no-config', 'x.json'], 'mutually exclusive'],
];

describe('usage errors', () => {
  it.each(usageCases)('%j exits with 64', async (args, message) => {
    const r = await run(args);
    expect(r.code).toBe(64);
    expect(r.err).toContain(message);
  });

  it('exits with 66 for missing inputs or config', async () => {
    expect((await run(['missing.json'])).code).toBe(66);
    expect((await run(['--config', 'nope.json', 'x.json'])).code).toBe(66);
  });

  it('exits with 64 for an invalid config file', async () => {
    writeFileSync(join(dir, '.s3policy-lint.json'), '{"target": "gcs"}');
    fixture('clean/cors.json', 'cors.json');
    const r = await run(['cors.json']);
    expect(r.code).toBe(64);
    expect(r.err).toContain('.s3policy-lint.json: target must be one of');
  });
});

describe('linting files', () => {
  it('exits 0 for clean files', async () => {
    fixture('clean/bucket-policy.json', 'bucket-policy.json');
    const r = await run(['bucket-policy.json']);
    expect(r.code).toBe(0);
    expect(r.out).toBe('No problems found in 1 file\n');
  });

  it('exits by the worst severity', async () => {
    fixture('rules/S3P003/bad-public-write.json', 'write.json');
    fixture('rules/S3P003/bad-public-read-aws-star.json', 'read.json');
    fixture('rules/S3P004/bad-partial.json', 'partial.json');
    expect((await run(['write.json'])).code).toBe(3);
    expect((await run(['read.json'])).code).toBe(2);
    expect((await run(['read.json', '--fail-on', 'error'])).code).toBe(0);
    expect((await run(['partial.json'])).code).toBe(0);
    expect((await run(['partial.json', '--fail-on', 'note'])).code).toBe(1);
    expect((await run(['write.json', '--fail-on', 'none'])).code).toBe(0);
  });

  it('applies --target, --versioned and --rule', async () => {
    fixture('rules/S3L006/bad-glacier.target-r2.json', 'lc.json');
    expect((await run(['lc.json'])).code).toBe(0);
    expect((await run(['lc.json', '--target', 'r2'])).code).toBe(3);
    expect((await run(['lc.json', '--target', 'r2', '--rule', 'S3L006=off'])).code).toBe(0);
    fixture('rules/S3L003/good-unversioned.json', 'exp.json');
    expect((await run(['exp.json'])).code).toBe(0);
    expect((await run(['exp.json', '--versioned'])).code).toBe(2);
  });

  it('honours --kind and --policy-type', async () => {
    writeFileSync(join(dir, 'odd.json'), '{"Rules": []}');
    expect((await run(['odd.json'])).out).toContain('S3L001');
    expect((await run(['odd.json', '--kind', 'cors'])).out).toContain('S3C001');
    fixture('rules/S3P007/good-identity.json', 'id.json');
    expect((await run(['id.json', '--policy-type', 'bucket'])).out).toContain('S3P007');
  });

  it('walks directories and skips files that are not S3 documents', async () => {
    fixture('clean/lifecycle.json', 'conf/lifecycle.json');
    fixture('rules/S3C002/bad-delete.json', 'conf/nested/cors.json');
    fixture('rules/S3P003/bad-public-write.json', 'conf/.hidden/policy.json');
    writeFileSync(join(dir, 'conf', 'package.json'), '{"name": "x"}');
    writeFileSync(join(dir, 'conf', 'notes.txt'), 'not json');
    const r = await run(['conf', '--format', 'json']);
    const report = JSON.parse(r.out) as { results: { file: string }[] };
    expect(report.results.map((x) => x.file)).toEqual([
      'conf/lifecycle.json',
      'conf/nested/cors.json',
    ]);
    expect(r.code).toBe(3);
  });

  it('reports unknown documents that are named explicitly', async () => {
    writeFileSync(join(dir, 'package.json'), '{"name": "x"}');
    const r = await run(['package.json']);
    expect(r.code).toBe(3);
    expect(r.out).toContain('S3X002');
  });

  it('reads stdin', async () => {
    const policy = readFileSync(join(FIXTURES, 'rules/S3P003/bad-public-write.json'), 'utf8');
    const r = await run(['-', '--format', 'sarif'], policy);
    const log = JSON.parse(r.out) as { runs: { results: { ruleId: string }[] }[] };
    expect(log.runs[0]?.results.map((x) => x.ruleId)).toContain('S3P003');
    expect(r.code).toBe(3);
  });

  it('writes the report to --output', async () => {
    fixture('clean/cors.json', 'cors.json');
    const r = await run(['cors.json', '-f', 'json', '-o', 'report.json']);
    expect(r.out).toBe('');
    const report = JSON.parse(readFileSync(join(dir, 'report.json'), 'utf8')) as {
      summary: { files: number };
    };
    expect(report.summary.files).toBe(1);
  });
});

describe('config file', () => {
  it('is discovered in the working directory and can suppress findings', async () => {
    fixture('rules/S3P003/bad-public-read-aws-star.json', 'policies/site.json');
    writeFileSync(
      join(dir, '.s3policy-lint.json'),
      JSON.stringify({
        ignore: [
          { rule: 'public-access', files: ['policies/site.json'], reason: 'static website' },
        ],
      }),
    );
    const r = await run(['policies/site.json']);
    expect(r.code).toBe(0);
    expect(r.out).toContain('1 suppressed by config');
    expect((await run(['policies/site.json', '--no-config'])).code).toBe(2);
  });

  it('resolves ignore globs relative to an explicit config file', async () => {
    fixture('rules/S3P003/bad-public-read-aws-star.json', 'policies/site.json');
    mkdirSync(join(dir, 'ci'));
    writeFileSync(
      join(dir, 'ci', 'lint.json'),
      JSON.stringify({
        failOn: 'error',
        target: 'aws',
        ignore: [{ rule: 'S3P003', files: ['../policies/*.json'] }],
      }),
    );
    const r = await run(['policies/site.json', '-c', 'ci/lint.json', '-f', 'json']);
    const report = JSON.parse(r.out) as { summary: { suppressed: number } };
    expect(report.summary.suppressed).toBe(1);
    expect(r.code).toBe(0);
  });
});

describe('exitCode', () => {
  it('ignores suppressed findings', () => {
    const results = [
      {
        file: 'a',
        kind: 'policy' as const,
        findings: [
          {
            ruleId: 'S3P003',
            ruleName: 'public-access',
            severity: 'error' as const,
            message: 'm',
            pointer: '',
            path: '/',
            line: 1,
            column: 1,
            suppressed: { reason: '' },
          },
        ],
      },
    ];
    expect(exitCode(results, 'warning')).toBe(0);
  });
});
