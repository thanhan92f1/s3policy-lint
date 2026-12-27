import type { FileResult } from '../types.js';
import { TOOL_NAME, VERSION } from '../version.js';
import { summarize } from './summary.js';

/** Machine-readable report; the shape is documented in the README. */
export function formatJson(results: readonly FileResult[]): string {
  const report = {
    tool: TOOL_NAME,
    version: VERSION,
    summary: summarize(results),
    results,
  };
  return `${JSON.stringify(report, null, 2)}\n`;
}
