import { readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { RULES } from '../src/rules.js';
import { FIXTURES, lintFixture } from './helpers.js';

const ruleDirs = readdirSync(`${FIXTURES}rules`).sort();

describe('fixture coverage', () => {
  it('has a fixture directory for every rule', () => {
    expect(ruleDirs).toEqual(RULES.map((r) => r.id).sort());
  });
});

for (const ruleId of ruleDirs) {
  describe(ruleId, () => {
    const files = readdirSync(`${FIXTURES}rules/${ruleId}`).sort();

    it('has at least one bad and one good fixture', () => {
      expect(files.some((f) => f.startsWith('bad-'))).toBe(true);
      expect(files.some((f) => f.startsWith('good-'))).toBe(true);
    });

    for (const file of files) {
      it(file, () => {
        const result = lintFixture(`rules/${ruleId}/${file}`);
        const hits = result.findings.filter((f) => f.ruleId === ruleId);
        if (file.startsWith('bad-')) {
          expect(hits.length, JSON.stringify(result.findings, null, 2)).toBeGreaterThan(0);
          for (const h of hits) {
            expect(h.line).toBeGreaterThan(0);
            expect(h.column).toBeGreaterThan(0);
            expect(h.message.length).toBeGreaterThan(10);
          }
        } else {
          expect(hits).toEqual([]);
        }
      });
    }
  });
}

describe('clean documents', () => {
  for (const file of readdirSync(`${FIXTURES}clean`).sort()) {
    it(`${file} has no findings`, () => {
      const result = lintFixture(`clean/${file}`);
      expect(result.kind).not.toBe('unknown');
      expect(result.findings).toEqual([]);
    });
  }
});
