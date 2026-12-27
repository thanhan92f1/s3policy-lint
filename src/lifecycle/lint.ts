import type { RuleContext } from '../context.js';
import { childPointer, isObject, type JsonObject, type JsonValue } from '../json.js';
import type { Target } from '../types.js';
import { didYouMean } from '../util.js';

const TOP_KEYS = ['Rules', 'TransitionDefaultMinimumObjectSize'];
const RULE_KEYS = [
  'ID',
  'Status',
  'Filter',
  'Prefix',
  'Expiration',
  'Transitions',
  'NoncurrentVersionTransitions',
  'NoncurrentVersionExpiration',
  'AbortIncompleteMultipartUpload',
];
const ACTION_KEYS = [
  'Expiration',
  'Transitions',
  'NoncurrentVersionTransitions',
  'NoncurrentVersionExpiration',
  'AbortIncompleteMultipartUpload',
] as const;
type ActionKey = (typeof ACTION_KEYS)[number];

const FILTER_KEYS = ['Prefix', 'Tag', 'And', 'ObjectSizeGreaterThan', 'ObjectSizeLessThan'];
const AND_KEYS = ['Prefix', 'Tags', 'ObjectSizeGreaterThan', 'ObjectSizeLessThan'];

/** Storage classes accepted by AWS S3 lifecycle transitions. */
export const AWS_TRANSITION_CLASSES = [
  'STANDARD_IA',
  'ONEZONE_IA',
  'INTELLIGENT_TIERING',
  'GLACIER_IR',
  'GLACIER',
  'DEEP_ARCHIVE',
];
const IA_CLASSES = new Set(['STANDARD_IA', 'ONEZONE_IA']);
const ZERO_DAY_CLASSES = new Set(['GLACIER', 'GLACIER_IR', 'DEEP_ARCHIVE', 'INTELLIGENT_TIERING']);
const DATE_RE = /^\d{4}-\d{2}-\d{2}(T00:00:00(\.0+)?(Z|[+-]00:?00))?$/;

interface Filter {
  prefix: string;
  tags: Map<string, string>;
  /** Exclusive lower bound on object size, -1 when absent. */
  gt: number;
  /** Exclusive upper bound on object size, Infinity when absent. */
  lt: number;
}

interface LRule {
  pointer: string;
  label: string;
  id: string | undefined;
  enabled: boolean;
  filter: Filter;
  actions: Set<ActionKey>;
  raw: JsonObject;
}

export function lintLifecycle(ctx: RuleContext): void {
  const doc = ctx.value;
  if (!isObject(doc)) {
    ctx.report('S3L001', '', 'A lifecycle configuration must be an object with a Rules array');
    return;
  }
  for (const k of Object.keys(doc)) {
    if (!TOP_KEYS.includes(k)) {
      ctx.report('S3L001', childPointer('', k), `Unknown element "${k}"${didYouMean(k, TOP_KEYS)}`);
    }
  }
  const rules = doc.Rules;
  if (!Array.isArray(rules) || rules.length === 0) {
    ctx.report('S3L001', Array.isArray(rules) ? '/Rules' : '', 'Rules must be a non-empty array');
    return;
  }
  if (rules.length > 1000) {
    ctx.report('S3L001', '/Rules', `${rules.length} rules; S3 allows at most 1000`);
  }

  const parsed: LRule[] = [];
  const ids = new Map<string, string>();
  rules.forEach((r, i) => {
    const p = childPointer('/Rules', i);
    if (!isObject(r)) {
      ctx.report('S3L001', p, 'Each rule must be an object');
      return;
    }
    parsed.push(parseRule(ctx, r, p, ids));
  });

  checkAbortMultipart(ctx, parsed);
  checkNoncurrent(ctx, parsed);
  checkOverlaps(ctx, parsed);
  checkTarget(ctx, parsed);
}

function ruleLabel(id: string | undefined, pointer: string): string {
  return id !== undefined && id !== '' ? `Rule "${id}"` : `Rule ${pointer}`;
}

function parseRule(
  ctx: RuleContext,
  r: JsonObject,
  pointer: string,
  ids: Map<string, string>,
): LRule {
  let id: string | undefined;
  if (r.ID !== undefined) {
    if (typeof r.ID !== 'string') {
      ctx.report('S3L001', childPointer(pointer, 'ID'), 'ID must be a string');
    } else {
      id = r.ID;
      if (id.length > 255) {
        ctx.report('S3L001', childPointer(pointer, 'ID'), 'ID is longer than 255 characters');
      }
      const prev = ids.get(id);
      if (prev !== undefined) {
        ctx.report(
          'S3L001',
          childPointer(pointer, 'ID'),
          `Duplicate rule ID "${id}" (first used at ${prev})`,
          { sid: id },
        );
      } else {
        ids.set(id, pointer);
      }
    }
  }
  const label = ruleLabel(id, pointer);
  const sid = id;
  const at = (k: string): string => childPointer(pointer, k);

  for (const k of Object.keys(r)) {
    if (!RULE_KEYS.includes(k)) {
      ctx.report('S3L001', at(k), `Unknown rule element "${k}"${didYouMean(k, RULE_KEYS)}`, {
        sid,
      });
    }
  }

  let enabled = false;
  if (r.Status === undefined) {
    ctx.report('S3L001', pointer, `${label} has no Status ("Enabled" or "Disabled")`, { sid });
  } else if (r.Status === 'Enabled' || r.Status === 'Disabled') {
    enabled = r.Status === 'Enabled';
  } else {
    ctx.report(
      'S3L001',
      at('Status'),
      `Status must be "Enabled" or "Disabled", got ${JSON.stringify(r.Status)}`,
      { sid },
    );
  }

  const filter = parseFilter(ctx, r, pointer, label, sid);

  const actions = new Set<ActionKey>();
  for (const k of ACTION_KEYS) if (r[k] !== undefined) actions.add(k);
  if (actions.size === 0) {
    ctx.report('S3L001', pointer, `${label} has no action (Expiration, Transitions, ...)`, { sid });
  }

  const hasTags = filter.tags.size > 0;
  let maxTransitionDays = -1;

  if (r.Expiration !== undefined) {
    const e = r.Expiration;
    const ep = at('Expiration');
    if (!isObject(e)) {
      ctx.report('S3L001', ep, 'Expiration must be an object', { sid });
    } else {
      onlyKeys(ctx, e, ep, ['Days', 'Date', 'ExpiredObjectDeleteMarker'], sid);
      const present = ['Days', 'Date', 'ExpiredObjectDeleteMarker'].filter(
        (k) => e[k] !== undefined,
      );
      if (present.length !== 1) {
        ctx.report(
          'S3L001',
          ep,
          'Expiration needs exactly one of Days, Date or ExpiredObjectDeleteMarker',
          { sid },
        );
      }
      checkDate(ctx, e.Date, childPointer(ep, 'Date'), sid);
      if (e.ExpiredObjectDeleteMarker !== undefined) {
        if (typeof e.ExpiredObjectDeleteMarker !== 'boolean') {
          ctx.report(
            'S3L001',
            childPointer(ep, 'ExpiredObjectDeleteMarker'),
            'ExpiredObjectDeleteMarker must be true or false',
            { sid },
          );
        }
        if (hasTags) {
          ctx.report(
            'S3L001',
            childPointer(ep, 'ExpiredObjectDeleteMarker'),
            'ExpiredObjectDeleteMarker cannot be used in a rule with a tag filter',
            { sid },
          );
        }
      }
    }
  }

  const transitions = (key: 'Transitions' | 'NoncurrentVersionTransitions'): void => {
    const list = r[key];
    if (list === undefined) return;
    const lp = at(key);
    if (!Array.isArray(list)) {
      ctx.report('S3L001', lp, `${key} must be an array`, { sid });
      return;
    }
    const dayKey = key === 'Transitions' ? 'Days' : 'NoncurrentDays';
    const allowed =
      key === 'Transitions'
        ? ['Days', 'Date', 'StorageClass']
        : ['NoncurrentDays', 'StorageClass', 'NewerNoncurrentVersions'];
    list.forEach((t, i) => {
      const tp = childPointer(lp, i);
      if (!isObject(t)) {
        ctx.report('S3L001', tp, `${key} entries must be objects`, { sid });
        return;
      }
      onlyKeys(ctx, t, tp, allowed, sid);
      if (typeof t.StorageClass !== 'string' || t.StorageClass === '') {
        ctx.report('S3L001', tp, 'Transition has no StorageClass', { sid });
      }
      if (key === 'Transitions') {
        if ((t.Days === undefined) === (t.Date === undefined)) {
          ctx.report('S3L001', tp, 'Transition needs exactly one of Days or Date', { sid });
        }
        checkDate(ctx, t.Date, childPointer(tp, 'Date'), sid);
      } else if (t.NoncurrentDays === undefined) {
        ctx.report('S3L001', tp, 'NoncurrentVersionTransition needs NoncurrentDays', { sid });
      }
      const days = t[dayKey];
      const cls = typeof t.StorageClass === 'string' ? t.StorageClass : '';
      if (days !== undefined) {
        checkTransitionDays(ctx, days, childPointer(tp, dayKey), cls, sid);
        if (key === 'Transitions' && typeof days === 'number') {
          maxTransitionDays = Math.max(maxTransitionDays, days);
        }
      }
    });
  };
  transitions('Transitions');
  transitions('NoncurrentVersionTransitions');

  if (isObject(r.Expiration) && typeof r.Expiration.Days === 'number') {
    const dp = childPointer(at('Expiration'), 'Days');
    checkPositiveDays(ctx, r.Expiration.Days, dp, 'Expiration Days', sid);
    if (maxTransitionDays >= 0 && r.Expiration.Days <= maxTransitionDays) {
      ctx.report(
        'S3L005',
        dp,
        `Expiration after ${r.Expiration.Days} days is not later than the transition after ${maxTransitionDays} days; S3 requires expiration to come after every transition`,
        { sid },
      );
    }
  } else if (isObject(r.Expiration) && r.Expiration.Days !== undefined) {
    checkPositiveDays(ctx, r.Expiration.Days, childPointer(at('Expiration'), 'Days'), 'Days', sid);
  }

  const nve = r.NoncurrentVersionExpiration;
  if (nve !== undefined) {
    const np = at('NoncurrentVersionExpiration');
    if (!isObject(nve)) {
      ctx.report('S3L001', np, 'NoncurrentVersionExpiration must be an object', { sid });
    } else {
      onlyKeys(ctx, nve, np, ['NoncurrentDays', 'NewerNoncurrentVersions'], sid);
      if (nve.NoncurrentDays === undefined) {
        ctx.report('S3L001', np, 'NoncurrentVersionExpiration needs NoncurrentDays', { sid });
      } else {
        checkPositiveDays(
          ctx,
          nve.NoncurrentDays,
          childPointer(np, 'NoncurrentDays'),
          'NoncurrentDays',
          sid,
        );
      }
    }
  }

  const abort = r.AbortIncompleteMultipartUpload;
  if (abort !== undefined) {
    const ap = at('AbortIncompleteMultipartUpload');
    if (!isObject(abort)) {
      ctx.report('S3L001', ap, 'AbortIncompleteMultipartUpload must be an object', { sid });
    } else {
      onlyKeys(ctx, abort, ap, ['DaysAfterInitiation'], sid);
      if (abort.DaysAfterInitiation === undefined) {
        ctx.report('S3L001', ap, 'AbortIncompleteMultipartUpload needs DaysAfterInitiation', {
          sid,
        });
      } else {
        checkPositiveDays(
          ctx,
          abort.DaysAfterInitiation,
          childPointer(ap, 'DaysAfterInitiation'),
          'DaysAfterInitiation',
          sid,
        );
      }
      if (hasTags) {
        ctx.report(
          'S3L001',
          ap,
          'AbortIncompleteMultipartUpload cannot be used in a rule with a tag filter (uploads have no tags yet)',
          { sid },
        );
      }
    }
  }

  return { pointer, label, id, enabled, filter, actions, raw: r };
}

function onlyKeys(
  ctx: RuleContext,
  obj: JsonObject,
  pointer: string,
  allowed: string[],
  sid: string | undefined,
): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) {
      ctx.report(
        'S3L001',
        childPointer(pointer, k),
        `Unknown element "${k}"${didYouMean(k, allowed)}`,
        {
          sid,
        },
      );
    }
  }
}

function checkDate(ctx: RuleContext, v: JsonValue | undefined, p: string, sid: string | undefined) {
  if (v === undefined) return;
  if (typeof v !== 'string' || !DATE_RE.test(v)) {
    ctx.report(
      'S3L001',
      p,
      `Date must be an ISO 8601 date at midnight UTC (e.g. "2027-01-01T00:00:00Z"), got ${JSON.stringify(v)}`,
      { sid },
    );
  }
}

function isInt(v: JsonValue): v is number {
  return typeof v === 'number' && Number.isInteger(v);
}

function checkPositiveDays(
  ctx: RuleContext,
  v: JsonValue,
  p: string,
  what: string,
  sid: string | undefined,
): void {
  if (!isInt(v)) {
    ctx.report('S3L005', p, `${what} must be a whole number of days, got ${JSON.stringify(v)}`, {
      sid,
    });
  } else if (v <= 0) {
    ctx.report('S3L005', p, `${what} is ${v}; it must be at least 1`, { sid });
  }
}

function checkTransitionDays(
  ctx: RuleContext,
  v: JsonValue,
  p: string,
  storageClass: string,
  sid: string | undefined,
): void {
  if (!isInt(v)) {
    ctx.report('S3L005', p, `Days must be a whole number of days, got ${JSON.stringify(v)}`, {
      sid,
    });
    return;
  }
  if (v < 0) {
    ctx.report('S3L005', p, `Days is ${v}; it cannot be negative`, { sid });
  } else if (IA_CLASSES.has(storageClass) && v < 30) {
    ctx.report(
      'S3L005',
      p,
      `Transition to ${storageClass} after ${v} days; S3 requires at least 30 days for IA classes`,
      { sid },
    );
  } else if (v === 0) {
    const ok = ZERO_DAY_CLASSES.has(storageClass);
    ctx.report(
      'S3L005',
      p,
      ok
        ? `Days 0 moves objects to ${storageClass} as soon as they are written; make sure this is intended`
        : `Days 0 is only accepted for GLACIER, GLACIER_IR, DEEP_ARCHIVE and INTELLIGENT_TIERING`,
      { sid, severity: ok ? 'warning' : 'error' },
    );
  }
}

function parseTags(
  ctx: RuleContext,
  v: JsonValue,
  p: string,
  out: Map<string, string>,
  sid: string | undefined,
): void {
  if (!isObject(v) || typeof v.Key !== 'string' || typeof v.Value !== 'string') {
    ctx.report('S3L001', p, 'Tag must be an object with string Key and Value', { sid });
    return;
  }
  if (out.has(v.Key)) {
    ctx.report('S3L001', p, `Tag key "${v.Key}" appears twice in the same filter`, { sid });
  }
  out.set(v.Key, v.Value);
}

function sizeValue(
  ctx: RuleContext,
  v: JsonValue | undefined,
  p: string,
  sid: string | undefined,
): number | undefined {
  if (v === undefined) return undefined;
  if (!isInt(v) || v < 0) {
    ctx.report('S3L001', p, 'Object size must be a non-negative integer (bytes)', { sid });
    return undefined;
  }
  return v;
}

function parseFilter(
  ctx: RuleContext,
  r: JsonObject,
  pointer: string,
  label: string,
  sid: string | undefined,
): Filter {
  const f: Filter = { prefix: '', tags: new Map(), gt: -1, lt: Infinity };
  const fp = childPointer(pointer, 'Filter');
  if (r.Filter !== undefined && r.Prefix !== undefined) {
    ctx.report(
      'S3L001',
      childPointer(pointer, 'Prefix'),
      `${label} has both Filter and the legacy rule-level Prefix; move the prefix into Filter`,
      { sid },
    );
  }
  if (r.Filter === undefined) {
    if (r.Prefix === undefined) {
      ctx.report(
        'S3L001',
        pointer,
        `${label} has no Filter; use "Filter": {} to match every object`,
        { sid },
      );
    } else if (typeof r.Prefix === 'string') {
      f.prefix = r.Prefix;
    } else {
      ctx.report('S3L001', childPointer(pointer, 'Prefix'), 'Prefix must be a string', { sid });
    }
    return f;
  }
  const filter = r.Filter;
  if (!isObject(filter)) {
    ctx.report('S3L001', fp, 'Filter must be an object', { sid });
    return f;
  }
  onlyKeys(ctx, filter, fp, FILTER_KEYS, sid);
  const present = FILTER_KEYS.filter((k) => filter[k] !== undefined);
  if (present.length > 1) {
    ctx.report(
      'S3L001',
      fp,
      `Filter combines ${present.join(' and ')} directly; wrap multiple conditions in "And"`,
      { sid },
    );
  }
  const readPredicates = (obj: JsonObject, base: string): void => {
    if (obj.Prefix !== undefined) {
      if (typeof obj.Prefix === 'string') f.prefix = obj.Prefix;
      else ctx.report('S3L001', childPointer(base, 'Prefix'), 'Prefix must be a string', { sid });
    }
    const gt = sizeValue(
      ctx,
      obj.ObjectSizeGreaterThan,
      childPointer(base, 'ObjectSizeGreaterThan'),
      sid,
    );
    const lt = sizeValue(
      ctx,
      obj.ObjectSizeLessThan,
      childPointer(base, 'ObjectSizeLessThan'),
      sid,
    );
    if (gt !== undefined) f.gt = gt;
    if (lt !== undefined) f.lt = lt;
    if (gt !== undefined && lt !== undefined && gt >= lt) {
      ctx.report(
        'S3L001',
        base,
        `ObjectSizeGreaterThan (${gt}) must be smaller than ObjectSizeLessThan (${lt})`,
        { sid },
      );
    }
  };
  readPredicates(filter, fp);
  if (filter.Tag !== undefined) parseTags(ctx, filter.Tag, childPointer(fp, 'Tag'), f.tags, sid);
  if (filter.And !== undefined) {
    const ap = childPointer(fp, 'And');
    const and = filter.And;
    if (!isObject(and)) {
      ctx.report('S3L001', ap, 'And must be an object', { sid });
    } else {
      onlyKeys(ctx, and, ap, AND_KEYS, sid);
      readPredicates(and, ap);
      if (and.Tags !== undefined) {
        if (!Array.isArray(and.Tags)) {
          ctx.report('S3L001', childPointer(ap, 'Tags'), 'Tags must be an array', { sid });
        } else {
          and.Tags.forEach((t, i) =>
            parseTags(ctx, t, childPointer(childPointer(ap, 'Tags'), i), f.tags, sid),
          );
        }
      }
    }
  }
  return f;
}

// ---------------------------------------------------------------- cross-rule checks

function checkAbortMultipart(ctx: RuleContext, rules: LRule[]): void {
  if (rules.length === 0) return;
  if (rules.some((r) => r.enabled && r.actions.has('AbortIncompleteMultipartUpload'))) return;
  ctx.report(
    'S3L002',
    '/Rules',
    'No enabled rule has AbortIncompleteMultipartUpload; parts of abandoned multipart uploads stay in the bucket and are billed until deleted. Add e.g. {"ID": "abort-mpu", "Status": "Enabled", "Filter": {}, "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}}',
  );
}

function filtersOverlap(a: Filter, b: Filter): boolean {
  if (!a.prefix.startsWith(b.prefix) && !b.prefix.startsWith(a.prefix)) return false;
  for (const [k, v] of a.tags) {
    const other = b.tags.get(k);
    if (other !== undefined && other !== v) return false;
  }
  return Math.max(a.gt, b.gt) + 1 < Math.min(a.lt, b.lt);
}

function checkNoncurrent(ctx: RuleContext, rules: LRule[]): void {
  const inferred = rules.some(
    (r) =>
      r.actions.has('NoncurrentVersionExpiration') ||
      r.actions.has('NoncurrentVersionTransitions') ||
      (isObject(r.raw.Expiration) && r.raw.Expiration.ExpiredObjectDeleteMarker !== undefined),
  );
  const versioned = ctx.options.versioning ?? inferred;
  if (!versioned) return;
  for (const r of rules) {
    if (!r.enabled || !isObject(r.raw.Expiration)) continue;
    const e = r.raw.Expiration;
    if (e.Days === undefined && e.Date === undefined) continue;
    const covered = rules.some(
      (o) =>
        o.enabled &&
        o.actions.has('NoncurrentVersionExpiration') &&
        filtersOverlap(o.filter, r.filter),
    );
    if (covered) continue;
    ctx.report(
      'S3L003',
      childPointer(r.pointer, 'Expiration'),
      `${r.label} expires current versions, but on a versioned bucket that only adds a delete marker; without NoncurrentVersionExpiration the old versions are kept (and billed) forever`,
      { sid: r.id },
    );
  }
}

function describeFilter(f: Filter): string {
  const parts = [`prefix "${f.prefix}"`];
  for (const [k, v] of f.tags) parts.push(`tag ${k}=${v}`);
  return parts.join(', ');
}

function checkOverlaps(ctx: RuleContext, rules: LRule[]): void {
  const enabled = rules.filter((r) => r.enabled);
  for (let i = 0; i < enabled.length; i++) {
    for (let j = i + 1; j < enabled.length; j++) {
      const a = enabled[i] as LRule;
      const b = enabled[j] as LRule;
      if (!filtersOverlap(a.filter, b.filter)) continue;
      const shared = ACTION_KEYS.filter((k) => a.actions.has(k) && b.actions.has(k));
      if (shared.length === 0) continue;
      ctx.report(
        'S3L004',
        b.pointer,
        `${b.label} (${describeFilter(b.filter)}) overlaps ${a.label} (${describeFilter(a.filter)}) and both define ${shared.join(', ')}; S3 resolves the conflict silently (the earliest expiration wins), so check this is intended`,
        { sid: b.id },
      );
    }
  }
}

function checkTarget(ctx: RuleContext, rules: LRule[]): void {
  const target: Target = ctx.options.target;
  for (const r of rules) {
    for (const key of ['Transitions', 'NoncurrentVersionTransitions'] as const) {
      const list = r.raw[key];
      if (!Array.isArray(list)) continue;
      list.forEach((t, i) => {
        if (!isObject(t) || typeof t.StorageClass !== 'string') return;
        const cls = t.StorageClass;
        const p = childPointer(childPointer(childPointer(r.pointer, key), i), 'StorageClass');
        const msg = storageClassProblem(target, cls);
        if (msg) ctx.report('S3L006', p, msg.text, { sid: r.id, severity: msg.severity });
      });
    }
    if (target === 'r2') {
      for (const key of ['NoncurrentVersionTransitions', 'NoncurrentVersionExpiration'] as const) {
        if (r.actions.has(key)) {
          ctx.report(
            'S3L006',
            childPointer(r.pointer, key),
            `Cloudflare R2 does not support object versioning, so ${key} has no effect`,
            { sid: r.id, severity: 'warning' },
          );
        }
      }
    }
  }
}

function storageClassProblem(
  target: Target,
  cls: string,
): { text: string; severity: 'error' | 'warning' } | undefined {
  const isAws = AWS_TRANSITION_CLASSES.includes(cls);
  switch (target) {
    case 'aws':
      if (isAws) return undefined;
      return {
        text: `"${cls}" is not a valid transition storage class${didYouMean(cls, AWS_TRANSITION_CLASSES)}; valid: ${AWS_TRANSITION_CLASSES.join(', ')}`,
        severity: 'error',
      };
    case 'r2':
      if (cls === 'STANDARD_IA') return undefined;
      return {
        text: `Cloudflare R2 lifecycle rules can only transition to STANDARD_IA (Infrequent Access), not "${cls}"`,
        severity: 'error',
      };
    case 'wasabi':
      return {
        text: `Wasabi has a single storage class; the transition to "${cls}" is not supported`,
        severity: 'error',
      };
    case 'minio':
      if (!isAws) return undefined;
      return {
        text: `MinIO transitions objects to a remote tier by name; "${cls}" only works if a tier with exactly that name was created with "mc ilm tier add"`,
        severity: 'warning',
      };
    case 'ceph':
      if (!isAws) return undefined;
      return {
        text: `Ceph RGW only knows storage classes defined in the zonegroup placement target (or a cloud-s3 tier); make sure "${cls}" is configured`,
        severity: 'warning',
      };
  }
}
