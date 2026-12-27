import type { RuleContext } from '../context.js';
import { childPointer, isObject, type JsonObject, type JsonValue } from '../json.js';
import { didYouMean } from '../util.js';

const RULE_KEYS = [
  'ID',
  'AllowedHeaders',
  'AllowedMethods',
  'AllowedOrigins',
  'ExposeHeaders',
  'MaxAgeSeconds',
];
const METHODS = ['GET', 'PUT', 'POST', 'DELETE', 'HEAD'];
const WRITE_METHODS = new Set(['PUT', 'POST', 'DELETE']);

/** Accepts `{"CORSRules": [...]}` or a bare array of rules (Cloudflare R2 style). */
export function lintCors(ctx: RuleContext): void {
  const doc = ctx.value;
  let rules: JsonValue;
  let base: string;
  if (Array.isArray(doc)) {
    rules = doc;
    base = '';
  } else if (isObject(doc)) {
    for (const k of Object.keys(doc)) {
      if (k !== 'CORSRules') {
        ctx.report(
          'S3C001',
          childPointer('', k),
          `Unknown element "${k}"${didYouMean(k, ['CORSRules'])}`,
        );
      }
    }
    rules = doc.CORSRules ?? null;
    base = '/CORSRules';
  } else {
    ctx.report('S3C001', '', 'A CORS configuration must be an object with a CORSRules array');
    return;
  }
  if (!Array.isArray(rules) || rules.length === 0) {
    ctx.report('S3C001', Array.isArray(rules) ? base : '', 'CORSRules must be a non-empty array');
    return;
  }
  if (rules.length > 100) {
    ctx.report('S3C001', base, `${rules.length} CORS rules; S3 allows at most 100`);
  }
  const ids = new Map<string, string>();
  rules.forEach((r, i) => {
    const p = childPointer(base, i);
    if (!isObject(r)) {
      ctx.report('S3C001', p, 'Each CORS rule must be an object');
      return;
    }
    lintRule(ctx, r, p, ids);
  });
}

function strings(
  ctx: RuleContext,
  r: JsonObject,
  key: string,
  pointer: string,
  sid: string | undefined,
  required: boolean,
): { value: string; pointer: string }[] {
  const v = r[key];
  const p = childPointer(pointer, key);
  if (v === undefined) {
    if (required) ctx.report('S3C001', pointer, `CORS rule has no ${key}`, { sid });
    return [];
  }
  const list = Array.isArray(v) ? v : [v];
  if (required && list.length === 0) {
    ctx.report('S3C001', p, `${key} must not be empty`, { sid });
  }
  const out: { value: string; pointer: string }[] = [];
  list.forEach((x, i) => {
    const xp = Array.isArray(v) ? childPointer(p, i) : p;
    if (typeof x === 'string') out.push({ value: x, pointer: xp });
    else ctx.report('S3C001', xp, `${key} entries must be strings`, { sid });
  });
  return out;
}

function isWildcardOrigin(o: string): boolean {
  return o === '*' || /^https?:\/\/\*$/i.test(o);
}

function lintRule(
  ctx: RuleContext,
  r: JsonObject,
  pointer: string,
  ids: Map<string, string>,
): void {
  let sid: string | undefined;
  if (r.ID !== undefined) {
    if (typeof r.ID !== 'string') {
      ctx.report('S3C001', childPointer(pointer, 'ID'), 'ID must be a string');
    } else {
      sid = r.ID;
      if (sid.length > 255) {
        ctx.report('S3C001', childPointer(pointer, 'ID'), 'ID is longer than 255 characters', {
          sid,
        });
      }
      const prev = ids.get(sid);
      if (prev !== undefined) {
        ctx.report('S3C001', childPointer(pointer, 'ID'), `Duplicate CORS rule ID "${sid}"`, {
          sid,
        });
      } else {
        ids.set(sid, pointer);
      }
    }
  }
  const label = sid !== undefined ? `CORS rule "${sid}"` : `CORS rule ${pointer}`;
  for (const k of Object.keys(r)) {
    if (!RULE_KEYS.includes(k)) {
      ctx.report(
        'S3C001',
        childPointer(pointer, k),
        `Unknown element "${k}"${didYouMean(k, RULE_KEYS)}`,
        {
          sid,
        },
      );
    }
  }

  const methods = strings(ctx, r, 'AllowedMethods', pointer, sid, true);
  const origins = strings(ctx, r, 'AllowedOrigins', pointer, sid, true);
  const headers = strings(ctx, r, 'AllowedHeaders', pointer, sid, false);
  const expose = strings(ctx, r, 'ExposeHeaders', pointer, sid, false);

  const validMethods = new Set<string>();
  for (const m of methods) {
    if (METHODS.includes(m.value)) {
      validMethods.add(m.value);
    } else {
      const hint = METHODS.includes(m.value.toUpperCase())
        ? ` (methods are case-sensitive: use "${m.value.toUpperCase()}")`
        : '';
      ctx.report(
        'S3C001',
        m.pointer,
        `"${m.value}" is not a CORS method S3 supports (GET, PUT, POST, DELETE, HEAD)${hint}`,
        { sid },
      );
    }
  }
  for (const o of origins) {
    if ((o.value.match(/\*/g) ?? []).length > 1) {
      ctx.report('S3C001', o.pointer, `AllowedOrigin "${o.value}" may contain at most one "*"`, {
        sid,
      });
    }
  }
  for (const h of headers) {
    if ((h.value.match(/\*/g) ?? []).length > 1) {
      ctx.report('S3C001', h.pointer, `AllowedHeader "${h.value}" may contain at most one "*"`, {
        sid,
      });
    }
  }
  for (const e of expose) {
    if (e.value.includes('*')) {
      ctx.report('S3C001', e.pointer, 'ExposeHeader does not support wildcards', { sid });
    }
  }
  if (r.MaxAgeSeconds !== undefined) {
    const v = r.MaxAgeSeconds;
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) {
      ctx.report(
        'S3C001',
        childPointer(pointer, 'MaxAgeSeconds'),
        `MaxAgeSeconds must be a non-negative integer, got ${JSON.stringify(v)}`,
        { sid },
      );
    }
  }

  const wildOrigin = origins.find((o) => isWildcardOrigin(o.value));
  const writes = [...validMethods].filter((m) => WRITE_METHODS.has(m));
  if (wildOrigin && writes.length > 0) {
    const severity = validMethods.has('DELETE') ? 'error' : 'warning';
    ctx.report(
      'S3C002',
      wildOrigin.pointer,
      `${label} lets any website send ${writes.join(', ')} requests from a visitor's browser (AllowedOrigin "${wildOrigin.value}"); list the origins that need write access`,
      { sid, severity },
    );
  }

  const wildHeader = headers.find((h) => h.value === '*');
  if (wildHeader && validMethods.size >= 3 && writes.length > 0) {
    ctx.report(
      'S3C003',
      wildHeader.pointer,
      `${label} allows every request header together with ${[...validMethods].join(', ')}; name the headers the client sends (e.g. Content-Type, x-amz-*)`,
      { sid },
    );
  }

  for (const o of origins) {
    const m = /^http:\/\/([^/:]+)/i.exec(o.value);
    if (!m) continue;
    const host = (m[1] ?? '').toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '*') continue;
    ctx.report(
      'S3C004',
      o.pointer,
      `AllowedOrigin "${o.value}" uses plain HTTP; pages served from it can be tampered with in transit`,
      { sid },
    );
  }
}
