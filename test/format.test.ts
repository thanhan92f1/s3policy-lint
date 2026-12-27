import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { applyIgnores } from '../src/config.js';
import { formatJson } from '../src/format/json.js';
import { buildSarif, formatSarif } from '../src/format/sarif.js';
import { formatText } from '../src/format/text.js';
import { RULES } from '../src/rules.js';
import type { FileResult } from '../src/types.js';
import { FIXTURES, lintFixture } from './helpers.js';

function sampleResults(): FileResult[] {
  const policy = lintFixture('sarif/policy.json');
  policy.file = 'policies/policy.json';
  applyIgnores(
    policy,
    [
      {
        rule: 'missing-tls-deny',
        files: ['policies/*.json'],
        reason: 'TLS is enforced by the proxy',
      },
    ],
    'policies/policy.json',
  );
  const lifecycle = lintFixture('sarif/lifecycle.xml');
  lifecycle.file = 'lifecycle rules/lifecycle.xml';
  return [policy, lifecycle];
}

describe('SARIF output', () => {
  it('matches the snapshot', () => {
    const log = buildSarif(sampleResults()) as {
      runs: { tool: { driver: Record<string, unknown> } }[];
    };
    const driver = log.runs[0]?.tool.driver ?? {};
    const rules = driver.rules as { id: string }[];
    delete driver.rules;
    const expected: unknown = JSON.parse(
      readFileSync(`${FIXTURES}sarif/expected.sarif.json`, 'utf8'),
    );
    expect(log).toEqual(expected);
    expect(rules.map((r) => r.id)).toEqual(RULES.map((r) => r.id));
  });

  it('describes every rule in the driver', () => {
    const log = JSON.parse(formatSarif([])) as {
      runs: { tool: { driver: { rules: Record<string, unknown>[] } }; results: unknown[] }[];
    };
    const run = log.runs[0];
    expect(run?.results).toEqual([]);
    for (const rule of run?.tool.driver.rules ?? []) {
      expect(rule).toMatchObject({
        id: expect.stringMatching(/^S3[XPLC]\d{3}$/),
        shortDescription: { text: expect.any(String) },
        defaultConfiguration: { level: expect.stringMatching(/^(error|warning|note)$/) },
      });
    }
  });

  it('uses file URIs for absolute paths', () => {
    const results: FileResult[] = [
      { file: '/srv/policies/a b.json', kind: 'policy', findings: [] },
      { file: 'C:\\policies\\b.json', kind: 'policy', findings: [] },
    ];
    const withFinding = (file: string): FileResult => {
      const r = lintFixture('sarif/policy.json');
      r.file = file;
      return r;
    };
    const log = buildSarif([
      withFinding(results[0]?.file ?? ''),
      withFinding(results[1]?.file ?? ''),
    ]) as {
      runs: { results: { locations: { physicalLocation: { artifactLocation: unknown } }[] }[] }[];
    };
    const locs = log.runs[0]?.results.map((r) => r.locations[0]?.physicalLocation.artifactLocation);
    expect(locs).toContainEqual({ uri: 'file:///srv/policies/a%20b.json' });
    expect(locs).toContainEqual({ uri: 'file:///C:/policies/b.json' });
  });
});

describe('text output', () => {
  it('lists visible findings and a summary', () => {
    const text = formatText(sampleResults());
    expect(text).toContain(
      'policies/policy.json\n  7:7     warning Statement "PublicRead" grants public',
    );
    expect(text).toContain('[S3P003 public-access]');
    expect(text).not.toContain('S3P007');
    expect(text).toContain('  6:17    error   Expiration Days is 0');
    expect(text.trimEnd().split('\n').pop()).toBe(
      '3 problems (1 error, 2 warnings, 0 notes) in 2 files, 1 suppressed by config',
    );
  });

  it('says when everything is clean', () => {
    expect(formatText([{ file: 'a.json', kind: 'policy', findings: [] }])).toBe(
      'No problems found in 1 file\n',
    );
  });
});

describe('JSON output', () => {
  it('includes a summary and all findings', () => {
    const report = JSON.parse(formatJson(sampleResults())) as {
      tool: string;
      summary: Record<string, number>;
      results: FileResult[];
    };
    expect(report.tool).toBe('s3policy-lint');
    expect(report.summary).toEqual({ error: 1, warning: 2, note: 0, suppressed: 1, files: 2 });
    const suppressed = report.results[0]?.findings.find((f) => f.ruleId === 'S3P007');
    expect(suppressed?.suppressed).toEqual({ reason: 'TLS is enforced by the proxy' });
  });
});
