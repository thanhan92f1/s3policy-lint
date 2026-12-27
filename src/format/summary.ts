import type { FileResult } from '../types.js';

export interface Summary {
  error: number;
  warning: number;
  note: number;
  suppressed: number;
  files: number;
}

export function summarize(results: readonly FileResult[]): Summary {
  const s: Summary = { error: 0, warning: 0, note: 0, suppressed: 0, files: results.length };
  for (const r of results) {
    for (const f of r.findings) {
      if (f.suppressed) s.suppressed++;
      else s[f.severity]++;
    }
  }
  return s;
}

export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}
