import { RULES } from '../rules.js';
import type { FileResult, Finding } from '../types.js';
import { TOOL_NAME, TOOL_URI, VERSION } from '../version.js';

const SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

function artifactLocation(file: string): { uri: string; uriBaseId?: string } {
  const f = file.replace(/\\/g, '/');
  if (/^[A-Za-z]:\//.test(f)) {
    return { uri: `file:///${f.split('/').map(encodeURIComponent).join('/').replace('%3A', ':')}` };
  }
  if (f.startsWith('/')) {
    return { uri: `file://${f.split('/').map(encodeURIComponent).join('/')}` };
  }
  return { uri: f.split('/').map(encodeURIComponent).join('/'), uriBaseId: '%SRCROOT%' };
}

function sarifResult(file: string, f: Finding, ruleIndex: number): Record<string, unknown> {
  const result: Record<string, unknown> = {
    ruleId: f.ruleId,
    ruleIndex,
    level: f.severity,
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: artifactLocation(file),
          region: { startLine: f.line, startColumn: f.column },
        },
        logicalLocations: [{ fullyQualifiedName: f.path, kind: 'element' }],
      },
    ],
  };
  if (f.suppressed) {
    const s: Record<string, string> = { kind: 'external' };
    if (f.suppressed.reason) s.justification = f.suppressed.reason;
    result.suppressions = [s];
  }
  return result;
}

/** Builds a SARIF 2.1.0 log with one run; every rule is listed in the driver. */
export function buildSarif(results: readonly FileResult[]): Record<string, unknown> {
  const index = new Map(RULES.map((r, i) => [r.id, i]));
  return {
    $schema: SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: VERSION,
            semanticVersion: VERSION,
            informationUri: TOOL_URI,
            rules: RULES.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.description },
              helpUri: `${TOOL_URI}#rules`,
              defaultConfiguration: { level: r.severity },
              properties: { tags: ['s3', r.kind === 'any' ? 'syntax' : r.kind] },
            })),
          },
        },
        columnKind: 'utf16CodeUnits',
        results: results.flatMap((r) =>
          r.findings.map((f) => sarifResult(r.file, f, index.get(f.ruleId) ?? -1)),
        ),
      },
    ],
  };
}

export function formatSarif(results: readonly FileResult[]): string {
  return `${JSON.stringify(buildSarif(results), null, 2)}\n`;
}
