import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { lintText } from '../src/lint.js';
import type { FileResult, LintOptions, Target } from '../src/types.js';

export const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));

/** Lint options encoded in a fixture file name, e.g. `bad-x.target-r2.versioned.json`. */
export function optionsFromName(name: string): LintOptions {
  const opts: LintOptions = {};
  for (const token of name.split('.')) {
    if (token.startsWith('target-')) opts.target = token.slice('target-'.length) as Target;
    if (token === 'versioned') opts.versioning = true;
    if (token === 'identity' || token === 'bucket') opts.policyType = token;
  }
  return opts;
}

export function lintFixture(relPath: string, extra: LintOptions = {}): FileResult {
  const name = relPath.split('/').pop() ?? relPath;
  const text = readFileSync(`${FIXTURES}${relPath}`, 'utf8');
  return lintText(text, { ...optionsFromName(name), ...extra }, relPath);
}

/** Lints an inline policy/config object. */
export function lintObject(value: unknown, options: LintOptions = {}): FileResult {
  return lintText(JSON.stringify(value, null, 2), options);
}

export function ids(result: FileResult): string[] {
  return result.findings.map((f) => f.ruleId);
}
