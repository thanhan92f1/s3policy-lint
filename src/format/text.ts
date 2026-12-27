import type { FileResult } from '../types.js';
import { plural, summarize } from './summary.js';

/** Human-readable report, one block per file with findings. */
export function formatText(results: readonly FileResult[]): string {
  const lines: string[] = [];
  for (const r of results) {
    const visible = r.findings.filter((f) => !f.suppressed);
    if (visible.length === 0) continue;
    lines.push(r.file);
    for (const f of visible) {
      const loc = `${f.line}:${f.column}`.padEnd(8);
      const sev = f.severity.padEnd(8);
      lines.push(`  ${loc}${sev}${f.message}  [${f.ruleId} ${f.ruleName}]`);
    }
    lines.push('');
  }
  const s = summarize(results);
  const total = s.error + s.warning + s.note;
  let tail =
    total === 0
      ? `No problems found in ${plural(s.files, 'file')}`
      : `${plural(total, 'problem')} (${plural(s.error, 'error')}, ${plural(s.warning, 'warning')}, ${plural(s.note, 'note')}) in ${plural(s.files, 'file')}`;
  if (s.suppressed > 0) tail += `, ${s.suppressed} suppressed by config`;
  lines.push(tail);
  return `${lines.join('\n')}\n`;
}
