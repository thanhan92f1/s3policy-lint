import type { ReportExtra, ResolvedOptions, RuleContext } from './context.js';
import { lintCors } from './cors/lint.js';
import {
  isObject,
  JsonSyntaxError,
  LineIndex,
  parseJson,
  splitPointer,
  type JsonValue,
} from './json.js';
import { lintLifecycle } from './lifecycle/lint.js';
import { lintPolicy } from './policy/lint.js';
import { findRule, ruleById } from './rules.js';
import type {
  DocumentKind,
  FileResult,
  Finding,
  LintOptions,
  Position,
  Severity,
  SeveritySetting,
} from './types.js';
import { parseXmlDocument, XmlSyntaxError } from './xml.js';

interface SourceDoc {
  value: JsonValue;
  kind: DocumentKind | undefined;
  locate(pointer: string): Position;
  display(pointer: string): string;
}

const SEVERITY_RANK: Record<Severity, number> = { note: 1, warning: 2, error: 3 };

export function severityRank(s: Severity): number {
  return SEVERITY_RANK[s];
}

/** Guesses the document kind from its JSON shape. */
export function detectKind(value: JsonValue): DocumentKind | undefined {
  if (Array.isArray(value)) {
    return value.length > 0 && value.every((r) => isObject(r) && 'AllowedOrigins' in r)
      ? 'cors'
      : undefined;
  }
  if (!isObject(value)) return undefined;
  if ('Statement' in value || 'Version' in value) return 'policy';
  if ('CORSRules' in value) return 'cors';
  if ('Rules' in value) return 'lifecycle';
  return undefined;
}

function resolveOptions(o: LintOptions): ResolvedOptions {
  return {
    target: o.target ?? 'aws',
    policyType: o.policyType ?? 'auto',
    versioning: o.versioning,
    extraActions: o.extraActions ?? [],
    extraConditionKeys: o.extraConditionKeys ?? [],
    broadCidr: { ipv4: o.broadCidr?.ipv4 ?? 8, ipv6: o.broadCidr?.ipv6 ?? 32 },
  };
}

function jsonDoc(text: string): { doc: SourceDoc; duplicates: string[] } {
  const parsed = parseJson(text);
  const lines = new LineIndex(text);
  const locateIn = (offsets: Map<string, number>, pointer: string): Position => {
    let p = pointer;
    while (true) {
      const off = offsets.get(p);
      if (off !== undefined) return lines.position(off);
      if (p === '') return { line: 1, column: 1 };
      p = p.slice(0, p.lastIndexOf('/'));
    }
  };
  let value = parsed.value;
  let locate = (pointer: string): Position => locateIn(parsed.offsets, pointer);
  // `aws s3api get-bucket-policy` prints {"Policy": "<policy as a JSON string>"}.
  if (isObject(value) && typeof value.Policy === 'string' && Object.keys(value).length === 1) {
    let inner: ReturnType<typeof parseJson>;
    try {
      inner = parseJson(value.Policy);
    } catch (err) {
      if (!(err instanceof JsonSyntaxError)) throw err;
      throw new JsonSyntaxError(
        `the "Policy" string is not valid JSON: ${err.message}`,
        parsed.offsets.get('/Policy') ?? 0,
      );
    }
    value = inner.value;
    const at = locateIn(parsed.offsets, '/Policy');
    locate = () => at;
    return {
      doc: { value, kind: 'policy', locate, display: (p) => p || '/' },
      duplicates: [...parsed.duplicates, ...inner.duplicates],
    };
  }
  return {
    doc: { value, kind: detectKind(value), locate, display: (p) => p || '/' },
    duplicates: parsed.duplicates,
  };
}

function xmlDoc(text: string): SourceDoc {
  const x = parseXmlDocument(text);
  const kinds: Record<string, DocumentKind> = {
    LifecycleConfiguration: 'lifecycle',
    BucketLifecycleConfiguration: 'lifecycle',
    CORSConfiguration: 'cors',
  };
  return { value: x.value, kind: kinds[x.rootName], locate: x.locate, display: x.display };
}

function severityFor(
  ruleId: string,
  wanted: Severity,
  overrides: Record<string, SeveritySetting>,
): Severity | undefined {
  const meta = ruleById(ruleId);
  const o = overrides[meta.id] ?? overrides[meta.name];
  if (o === 'off') return undefined;
  return o ?? wanted;
}

/**
 * Lints one document (JSON or XML text). Never throws for malformed input:
 * syntax errors are returned as S3X001 findings.
 */
export function lintText(text: string, options: LintOptions = {}, file = '<input>'): FileResult {
  const findings: Finding[] = [];
  const overrides = options.rules ?? {};
  for (const key of Object.keys(overrides)) {
    if (!findRule(key)) throw new Error(`unknown rule "${key}" in severity overrides`);
  }

  const push = (
    ruleId: string,
    pos: Position,
    pointer: string,
    path: string,
    message: string,
    extra: ReportExtra = {},
  ): void => {
    const meta = ruleById(ruleId);
    const severity = severityFor(ruleId, extra.severity ?? meta.severity, overrides);
    if (!severity) return;
    const f: Finding = {
      ruleId,
      ruleName: meta.name,
      severity,
      message,
      pointer,
      path,
      line: pos.line,
      column: pos.column,
    };
    if (extra.sid !== undefined) f.sid = extra.sid;
    findings.push(f);
  };

  const trimmed = text.replace(/^\uFEFF/, '').trimStart();
  let doc: SourceDoc;
  try {
    if (trimmed.startsWith('<')) {
      doc = xmlDoc(text);
    } else {
      const j = jsonDoc(text);
      doc = j.doc;
      for (const d of j.duplicates) {
        const last = splitPointer(d).pop() ?? '';
        push(
          'S3X003',
          doc.locate(d),
          d,
          doc.display(d),
          `Duplicate key "${last}"; only the last value is used`,
        );
      }
    }
  } catch (err) {
    if (err instanceof JsonSyntaxError) {
      const pos = new LineIndex(text).position(err.offset);
      push('S3X001', pos, '', '/', `Invalid JSON: ${err.message}`);
      return { file, kind: 'unknown', findings };
    }
    if (err instanceof XmlSyntaxError) {
      push(
        'S3X001',
        { line: err.line, column: err.column },
        '',
        '/',
        `Invalid XML: ${err.message}`,
      );
      return { file, kind: 'unknown', findings };
    }
    throw err;
  }

  const kind = options.kind && options.kind !== 'auto' ? options.kind : doc.kind;
  if (!kind) {
    push(
      'S3X002',
      { line: 1, column: 1 },
      '',
      '/',
      'Cannot tell whether this is a bucket/IAM policy (Statement), a lifecycle configuration (Rules) or a CORS configuration (CORSRules); use --kind',
    );
    return { file, kind: 'unknown', findings };
  }

  const ctx: RuleContext = {
    value: doc.value,
    options: resolveOptions(options),
    report: (ruleId, pointer, message, extra) =>
      push(ruleId, doc.locate(pointer), pointer, doc.display(pointer), message, extra),
  };
  if (kind === 'policy') lintPolicy(ctx);
  else if (kind === 'lifecycle') lintLifecycle(ctx);
  else lintCors(ctx);

  findings.sort(
    (a, b) =>
      a.line - b.line ||
      a.column - b.column ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.message.localeCompare(b.message),
  );
  return { file, kind, findings };
}
