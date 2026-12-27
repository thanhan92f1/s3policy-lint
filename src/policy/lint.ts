import type { RuleContext } from '../context.js';
import { childPointer, isObject, type JsonObject, type JsonValue } from '../json.js';
import type { Severity } from '../types.js';
import { didYouMean, stableStringify } from '../util.js';
import {
  accessCategory,
  ALL_S3_ACTIONS,
  expandAction,
  lookupAction,
  type AccessCategory,
  type ResourceLevel,
} from './actions.js';
import { describeSize, parseCidr } from './cidr.js';
import {
  KNOWN_KEY_NAMES,
  lookupConditionKey,
  OPERATOR_NAMES,
  parseOperator,
  RESTRICTING_KEYS,
  type OperatorType,
  type ParsedOperator,
} from './conditions.js';

const TOP_LEVEL_KEYS = ['Version', 'Id', 'Statement'];
const STATEMENT_KEYS = [
  'Sid',
  'Effect',
  'Principal',
  'NotPrincipal',
  'Action',
  'NotAction',
  'Resource',
  'NotResource',
  'Condition',
];
const PRINCIPAL_TYPES = ['AWS', 'Service', 'Federated', 'CanonicalUser'];
const ACTION_RE = /^[A-Za-z0-9-]+:[A-Za-z0-9*?]+$/;

interface ConditionEntry {
  operator: string;
  parsed: ParsedOperator | undefined;
  key: string;
  values: JsonValue[];
  pointer: string;
}

interface Statement {
  pointer: string;
  sid: string | undefined;
  effect: 'Allow' | 'Deny' | undefined;
  principalKey: 'Principal' | 'NotPrincipal' | undefined;
  principal: JsonValue | undefined;
  actionKey: 'Action' | 'NotAction' | undefined;
  actions: { value: string; pointer: string }[];
  resourceKey: 'Resource' | 'NotResource' | undefined;
  resources: { value: string; pointer: string }[];
  conditions: ConditionEntry[];
  condition: JsonValue | undefined;
}

export function lintPolicy(ctx: RuleContext): void {
  const doc = ctx.value;
  if (!isObject(doc)) {
    ctx.report('S3P001', '', 'A policy must be a JSON object');
    return;
  }
  for (const key of Object.keys(doc)) {
    if (!TOP_LEVEL_KEYS.includes(key)) {
      ctx.report(
        'S3P001',
        childPointer('', key),
        `Unknown top-level element "${key}"${didYouMean(key, TOP_LEVEL_KEYS)}`,
      );
    }
  }
  checkVersion(ctx, doc);
  if (doc.Id !== undefined && typeof doc.Id !== 'string') {
    ctx.report('S3P001', '/Id', 'Id must be a string');
  }

  const statements = collectStatements(ctx, doc);
  if (statements.length === 0) return;

  const hasPrincipal = statements.some((s) => s.principalKey !== undefined);
  let policyType = ctx.options.policyType;
  if (policyType === 'auto') policyType = hasPrincipal ? 'bucket' : 'identity';

  for (const s of statements) {
    if (policyType === 'bucket' && s.principalKey === undefined) {
      ctx.report(
        'S3P001',
        s.pointer,
        `${label(s)} has no Principal; every statement of a bucket policy needs one`,
        { sid: s.sid },
      );
    }
    if (policyType === 'identity' && s.principalKey !== undefined) {
      ctx.report(
        'S3P001',
        childPointer(s.pointer, s.principalKey),
        `${label(s)} has a ${s.principalKey}, which is not allowed in an identity (user/role) policy`,
        { sid: s.sid },
      );
    }
    checkActions(ctx, s);
    checkResources(ctx, s, policyType === 'bucket');
    checkConditions(ctx, s);
    checkResourceLevel(ctx, s);
    checkPublic(ctx, s);
    checkNegations(ctx, s);
    checkWildcards(ctx, s);
  }
  if (policyType === 'bucket') {
    checkTls(ctx, statements);
    checkMultipleBuckets(ctx, statements);
  }
  checkConflicts(ctx, statements);
}

function label(s: Statement): string {
  return s.sid !== undefined ? `Statement "${s.sid}"` : `Statement ${s.pointer}`;
}

function checkVersion(ctx: RuleContext, doc: JsonObject): void {
  const usesVariables = JSON.stringify(doc.Statement ?? null).includes('${');
  const varNote = usesVariables ? '; policy variables such as ${aws:username} will not work' : '';
  if (doc.Version === undefined) {
    ctx.report(
      'S3P002',
      '',
      `Version is missing, so the policy is evaluated with the 2008-10-17 language${varNote}. Add "Version": "2012-10-17"`,
    );
  } else if (doc.Version === '2008-10-17') {
    ctx.report('S3P002', '/Version', `Version 2008-10-17 is outdated${varNote}. Use "2012-10-17"`);
  } else if (doc.Version !== '2012-10-17') {
    ctx.report(
      'S3P001',
      '/Version',
      `Version must be "2012-10-17" (or the legacy "2008-10-17"), got ${JSON.stringify(doc.Version)}`,
    );
  }
}

function stringList(
  ctx: RuleContext,
  value: JsonValue,
  pointer: string,
  what: string,
  sid: string | undefined,
): { value: string; pointer: string }[] {
  if (typeof value === 'string') return [{ value, pointer }];
  if (Array.isArray(value)) {
    if (value.length === 0) {
      ctx.report('S3P001', pointer, `${what} must not be an empty array`, { sid });
    }
    const out: { value: string; pointer: string }[] = [];
    value.forEach((v, i) => {
      const p = childPointer(pointer, i);
      if (typeof v === 'string') out.push({ value: v, pointer: p });
      else ctx.report('S3P001', p, `${what} entries must be strings`, { sid });
    });
    return out;
  }
  ctx.report('S3P001', pointer, `${what} must be a string or an array of strings`, { sid });
  return [];
}

function collectStatements(ctx: RuleContext, doc: JsonObject): Statement[] {
  const raw = doc.Statement;
  if (raw === undefined) {
    ctx.report('S3P001', '', 'Policy has no Statement element');
    return [];
  }
  let items: { value: JsonValue; pointer: string }[];
  if (Array.isArray(raw)) {
    if (raw.length === 0) ctx.report('S3P001', '/Statement', 'Statement array is empty');
    items = raw.map((value, i) => ({ value, pointer: childPointer('/Statement', i) }));
  } else if (isObject(raw)) {
    items = [{ value: raw, pointer: '/Statement' }];
  } else {
    ctx.report('S3P001', '/Statement', 'Statement must be an object or an array of objects');
    return [];
  }

  const out: Statement[] = [];
  const sids = new Map<string, string>();
  for (const { value, pointer } of items) {
    if (!isObject(value)) {
      ctx.report('S3P001', pointer, 'Each statement must be an object');
      continue;
    }
    out.push(parseStatement(ctx, value, pointer, sids));
  }
  return out;
}

function parseStatement(
  ctx: RuleContext,
  st: JsonObject,
  pointer: string,
  sids: Map<string, string>,
): Statement {
  let sid: string | undefined;
  if (st.Sid !== undefined) {
    if (typeof st.Sid !== 'string') {
      ctx.report('S3P001', childPointer(pointer, 'Sid'), 'Sid must be a string');
    } else {
      sid = st.Sid;
      const prev = sids.get(sid);
      if (prev !== undefined && sid !== '') {
        ctx.report(
          'S3P001',
          childPointer(pointer, 'Sid'),
          `Duplicate Sid "${sid}" (first used at ${prev}); Sid values must be unique`,
          { sid },
        );
      } else {
        sids.set(sid, pointer);
      }
    }
  }
  for (const key of Object.keys(st)) {
    if (!STATEMENT_KEYS.includes(key)) {
      ctx.report(
        'S3P001',
        childPointer(pointer, key),
        `Unknown statement element "${key}"${didYouMean(key, STATEMENT_KEYS)}`,
        { sid },
      );
    }
  }

  let effect: Statement['effect'];
  if (st.Effect === undefined) {
    ctx.report('S3P001', pointer, 'Statement has no Effect', { sid });
  } else if (st.Effect === 'Allow' || st.Effect === 'Deny') {
    effect = st.Effect;
  } else {
    const shown = JSON.stringify(st.Effect);
    const hint = typeof st.Effect === 'string' ? didYouMean(st.Effect, ['Allow', 'Deny']) : '';
    ctx.report(
      'S3P001',
      childPointer(pointer, 'Effect'),
      `Effect must be "Allow" or "Deny" (case-sensitive), got ${shown}${hint}`,
      { sid },
    );
  }

  const principalKey = pick(ctx, st, pointer, 'Principal', 'NotPrincipal', false, sid);
  const actionKey = pick(ctx, st, pointer, 'Action', 'NotAction', true, sid);
  const actions = actionKey
    ? stringList(ctx, st[actionKey] ?? null, childPointer(pointer, actionKey), actionKey, sid)
    : [];
  // MinIO admin (and KMS) statements do not take a Resource.
  const adminOnly =
    ctx.options.target === 'minio' &&
    actions.length > 0 &&
    actions.every((a) => /^(admin|kms):/i.test(a.value));
  const resourceKey = pick(ctx, st, pointer, 'Resource', 'NotResource', !adminOnly, sid);

  const principal = principalKey ? st[principalKey] : undefined;
  if (principalKey && principal !== undefined) {
    checkPrincipalShape(ctx, principal, childPointer(pointer, principalKey), sid);
  }
  const resources = resourceKey
    ? stringList(ctx, st[resourceKey] ?? null, childPointer(pointer, resourceKey), resourceKey, sid)
    : [];

  const conditions: ConditionEntry[] = [];
  const cond = st.Condition;
  if (cond !== undefined) {
    const cp = childPointer(pointer, 'Condition');
    if (!isObject(cond)) {
      ctx.report('S3P001', cp, 'Condition must be an object', { sid });
    } else {
      for (const [operator, block] of Object.entries(cond)) {
        const op = childPointer(cp, operator);
        if (!isObject(block)) {
          ctx.report('S3P001', op, `Condition operator ${operator} must map to an object of keys`, {
            sid,
          });
          continue;
        }
        const parsed = parseOperator(operator);
        for (const [key, v] of Object.entries(block)) {
          const kp = childPointer(op, key);
          const values = Array.isArray(v) ? v : [v];
          for (const [i, item] of values.entries()) {
            if (item === null || typeof item === 'object') {
              const p = Array.isArray(v) ? childPointer(kp, i) : kp;
              ctx.report('S3P001', p, 'Condition values must be strings, numbers or booleans', {
                sid,
              });
            }
          }
          conditions.push({ operator, parsed, key, values, pointer: kp });
        }
      }
    }
  }

  return {
    pointer,
    sid,
    effect,
    principalKey,
    principal,
    actionKey,
    actions,
    resourceKey,
    resources,
    conditions,
    condition: cond,
  };
}

function pick<A extends string, B extends string>(
  ctx: RuleContext,
  st: JsonObject,
  pointer: string,
  a: A,
  b: B,
  required: boolean,
  sid: string | undefined,
): A | B | undefined {
  const hasA = st[a] !== undefined;
  const hasB = st[b] !== undefined;
  if (hasA && hasB) {
    ctx.report(
      'S3P001',
      childPointer(pointer, b),
      `A statement cannot contain both ${a} and ${b}`,
      {
        sid,
      },
    );
    return a;
  }
  if (hasA) return a;
  if (hasB) return b;
  if (required) ctx.report('S3P001', pointer, `Statement needs ${a} or ${b}`, { sid });
  return undefined;
}

function checkPrincipalShape(
  ctx: RuleContext,
  principal: JsonValue,
  pointer: string,
  sid: string | undefined,
): void {
  if (principal === '*') return;
  if (!isObject(principal)) {
    ctx.report(
      'S3P001',
      pointer,
      'Principal must be "*" or an object such as {"AWS": "arn:aws:iam::111122223333:root"}',
      { sid },
    );
    return;
  }
  for (const [type, v] of Object.entries(principal)) {
    const p = childPointer(pointer, type);
    if (!PRINCIPAL_TYPES.includes(type)) {
      ctx.report(
        'S3P001',
        p,
        `Unknown principal type "${type}"${didYouMean(type, PRINCIPAL_TYPES)}`,
        { sid },
      );
    }
    const list = Array.isArray(v) ? v : [v];
    if (list.length === 0 || list.some((x) => typeof x !== 'string' || x === '')) {
      ctx.report('S3P001', p, `Principal ${type} must be a non-empty string or array of strings`, {
        sid,
      });
    }
  }
}

function isPublicPrincipal(principal: JsonValue | undefined): boolean {
  if (principal === '*') return true;
  if (!isObject(principal)) return false;
  const aws = principal.AWS;
  if (aws === '*') return true;
  return Array.isArray(aws) && aws.includes('*');
}

// ---------------------------------------------------------------- actions

function checkActions(ctx: RuleContext, s: Statement): void {
  const extra = ctx.options.extraActions;
  const extraLower = new Set(extra.map((e) => e.toLowerCase()));
  const target = ctx.options.target;
  for (const a of s.actions) {
    if (a.value === '*') continue;
    if (!ACTION_RE.test(a.value)) {
      ctx.report(
        'S3P001',
        a.pointer,
        `Action "${a.value}" is not of the form "service:ActionName"`,
        { sid: s.sid },
      );
      continue;
    }
    const service = a.value.slice(0, a.value.indexOf(':')).toLowerCase();
    if (service === 'admin') {
      if (target !== 'minio') {
        ctx.report(
          'S3P010',
          a.pointer,
          `"${a.value}" is a MinIO admin action; it has no meaning on target "${target}" (use --target minio)`,
          { sid: s.sid },
        );
      }
      continue;
    }
    if (service !== 's3' || extraLower.has(a.value.toLowerCase())) continue;
    if (/[*?]/.test(a.value)) {
      if (a.value.toLowerCase() === 's3:*') continue;
      if (expandAction(a.value, extra).length === 0) {
        ctx.report('S3P010', a.pointer, `"${a.value}" does not match any known S3 action`, {
          sid: s.sid,
        });
      }
      continue;
    }
    const info = lookupAction(a.value);
    if (!info) {
      const hint = didYouMean(
        a.value,
        ALL_S3_ACTIONS.map((x) => x.name),
      );
      ctx.report('S3P010', a.pointer, `Unknown S3 action "${a.value}"${hint}`, { sid: s.sid });
    } else if (info.minioOnly && target !== 'minio') {
      ctx.report(
        'S3P010',
        a.pointer,
        `"${info.name}" exists only in MinIO; target "${target}" will reject or ignore it`,
        { sid: s.sid, severity: 'note' },
      );
    }
  }
}

function checkWildcards(ctx: RuleContext, s: Statement): void {
  if (s.effect !== 'Allow' || s.actionKey !== 'Action') return;
  for (const a of s.actions) {
    const v = a.value.toLowerCase();
    if (v === '*' || v === 's3:*' || v === 'admin:*') {
      ctx.report(
        'S3P004',
        a.pointer,
        v === 'admin:*'
          ? `${label(s)} allows "${a.value}", which grants every MinIO admin action`
          : `${label(s)} allows "${a.value}", which grants every S3 action including deleting the bucket and changing its policy`,
        { sid: s.sid },
      );
    } else if (/[*?]/.test(v) && v.startsWith('s3:')) {
      const n = expandAction(a.value, ctx.options.extraActions).length;
      ctx.report(
        'S3P004',
        a.pointer,
        `${label(s)} allows the wildcard "${a.value}" (${n} known actions); list the actions you need`,
        { sid: s.sid, severity: 'note' },
      );
    }
  }
}

function checkNegations(ctx: RuleContext, s: Statement): void {
  if (s.effect !== 'Allow') return;
  if (s.principalKey === 'NotPrincipal') {
    ctx.report(
      'S3P005',
      childPointer(s.pointer, 'NotPrincipal'),
      `${label(s)} uses Allow with NotPrincipal, which grants access to every principal except those listed (including anonymous users)`,
      { sid: s.sid },
    );
  }
  if (s.actionKey === 'NotAction') {
    ctx.report(
      'S3P006',
      childPointer(s.pointer, 'NotAction'),
      `${label(s)} uses Allow with NotAction, which grants every action not listed, including actions added in the future`,
      { sid: s.sid },
    );
  }
  if (s.resourceKey === 'NotResource') {
    ctx.report(
      'S3P006',
      childPointer(s.pointer, 'NotResource'),
      `${label(s)} uses Allow with NotResource, which grants access to every resource not listed`,
      { sid: s.sid },
    );
  }
}

// ---------------------------------------------------------------- public access

function isRestricting(c: ConditionEntry): boolean {
  if (!c.parsed || c.parsed.negated || c.parsed.ifExists || c.parsed.base === 'Null') return false;
  if (!RESTRICTING_KEYS.has(c.key.toLowerCase())) return false;
  if (c.values.length === 0) return false;
  if (c.parsed.type === 'ip') {
    return c.values.every((v) => {
      const cidr = typeof v === 'string' ? parseCidr(v) : undefined;
      return cidr !== undefined && cidr.prefix > 0;
    });
  }
  if (c.parsed.type === 'bool') return true;
  return c.values.every((v) => typeof v !== 'string' || !/^[*?]+$/.test(v));
}

const CATEGORY_RANK: Record<AccessCategory, number> = { read: 0, list: 1, write: 2 };

function checkPublic(ctx: RuleContext, s: Statement): void {
  if (s.effect !== 'Allow' || s.principalKey !== 'Principal') return;
  if (!isPublicPrincipal(s.principal)) return;
  if (s.conditions.some(isRestricting)) return;

  const pointer = childPointer(s.pointer, 'Principal');
  if (s.actionKey === 'NotAction') {
    ctx.report(
      'S3P003',
      pointer,
      `${label(s)} allows anonymous access to every action except those in NotAction`,
      { sid: s.sid },
    );
    return;
  }
  const found: Record<AccessCategory, string[]> = { read: [], list: [], write: [] };
  for (const a of s.actions) {
    const v = a.value;
    const lower = v.toLowerCase();
    if (lower === '*' || lower === 's3:*') {
      found.write.push(v);
      continue;
    }
    if (!lower.startsWith('s3:')) continue;
    if (/[*?]/.test(v)) {
      const cats = new Set(expandAction(v).map((x) => accessCategory(x.name)));
      const top = (['write', 'list', 'read'] as const).find((c) => cats.has(c));
      if (top) found[top].push(v);
      continue;
    }
    found[accessCategory(v)].push(v);
  }
  let worst: AccessCategory | undefined;
  for (const c of ['read', 'list', 'write'] as const) {
    if (found[c].length > 0 && (worst === undefined || CATEGORY_RANK[c] > CATEGORY_RANK[worst])) {
      worst = c;
    }
  }
  if (!worst) return;
  const severity: Severity = worst === 'write' ? 'error' : 'warning';
  const actions = [...found.write, ...found.list, ...found.read].join(', ');
  ctx.report(
    'S3P003',
    pointer,
    `${label(s)} grants public (anonymous) ${worst} access: ${actions}. Restrict the Principal or add a condition such as aws:SourceIp, aws:SourceVpce or aws:PrincipalOrgID`,
    { sid: s.sid, severity },
  );
}

// ---------------------------------------------------------------- resources

interface ParsedArn {
  partition: string;
  service: string;
  region: string;
  account: string;
  resource: string;
}

function parseArn(s: string): ParsedArn | undefined {
  const parts = s.split(':');
  if (parts.length < 6 || parts[0] !== 'arn') return undefined;
  return {
    partition: parts[1] ?? '',
    service: parts[2] ?? '',
    region: parts[3] ?? '',
    account: parts[4] ?? '',
    resource: parts.slice(5).join(':'),
  };
}

/** Bucket name from a plain S3 ARN (`arn:aws:s3:::bucket/key`), else undefined. */
function bucketOf(arn: ParsedArn): string | undefined {
  if (arn.service !== 's3' || arn.region !== '' || arn.account !== '') return undefined;
  const slash = arn.resource.indexOf('/');
  return slash >= 0 ? arn.resource.slice(0, slash) : arn.resource;
}

function checkResources(ctx: RuleContext, s: Statement, bucketPolicy: boolean): void {
  for (const r of s.resources) {
    const v = r.value;
    if (v === '*') continue;
    if (/^s3:\/\//i.test(v)) {
      const rest = v.replace(/^s3:\/\//i, '');
      ctx.report(
        'S3P009',
        r.pointer,
        `Resource "${v}" uses s3:// syntax; policies need an ARN such as "arn:aws:s3:::${rest}"`,
        { sid: s.sid },
      );
      continue;
    }
    const arn = parseArn(v);
    if (!arn) {
      const looksLikeBucket = /^[a-z0-9][a-z0-9.-]*(\/.*)?$/.test(v);
      const hint = looksLikeBucket ? ` (did you mean "arn:aws:s3:::${v}"?)` : '';
      ctx.report('S3P009', r.pointer, `Resource "${v}" is not a valid ARN${hint}`, {
        sid: s.sid,
      });
      continue;
    }
    if (!/^aws(-[a-z]+)*$/.test(arn.partition)) {
      ctx.report(
        'S3P009',
        r.pointer,
        `Resource "${v}" has an invalid partition "${arn.partition}"`,
        {
          sid: s.sid,
        },
      );
      continue;
    }
    if (arn.service !== 's3' && !arn.service.startsWith('s3')) {
      if (bucketPolicy) {
        ctx.report(
          'S3P009',
          r.pointer,
          `Resource "${v}" belongs to service "${arn.service}"; a bucket policy can only reference S3 resources`,
          { sid: s.sid },
        );
      }
      continue;
    }
    const bucket = bucketOf(arn);
    if (bucket === undefined) continue;
    if (bucket === '') {
      ctx.report('S3P009', r.pointer, `Resource "${v}" has an empty bucket name`, { sid: s.sid });
    } else if (!bucket.includes('${') && !/^[a-z0-9.*?-]+$/.test(bucket)) {
      ctx.report(
        'S3P009',
        r.pointer,
        `Bucket name "${bucket}" in "${v}" contains characters that are not valid in S3 bucket names (lowercase letters, digits, "." and "-")`,
        { sid: s.sid, severity: 'warning' },
      );
    }
  }
}

function checkMultipleBuckets(ctx: RuleContext, statements: Statement[]): void {
  const seen = new Map<string, string>();
  for (const s of statements) {
    if (s.resourceKey !== 'Resource') continue;
    for (const r of s.resources) {
      const arn = parseArn(r.value);
      const bucket = arn ? bucketOf(arn) : undefined;
      if (!bucket || /[*?$]/.test(bucket)) continue;
      if (seen.size > 0 && !seen.has(bucket)) {
        const first = [...seen.keys()][0];
        ctx.report(
          'S3P009',
          r.pointer,
          `Bucket policy references bucket "${bucket}" as well as "${first}"; a bucket policy can only cover the bucket it is attached to`,
          { sid: s.sid, severity: 'warning' },
        );
      }
      if (!seen.has(bucket)) seen.set(bucket, r.pointer);
    }
  }
}

function coverage(resources: { value: string }[]): { bucket: boolean; object: boolean } {
  const cov = { bucket: false, object: false };
  for (const r of resources) {
    if (r.value === '*') return { bucket: true, object: true };
    const arn = parseArn(r.value);
    const bucket = arn ? bucketOf(arn) : undefined;
    if (!arn || bucket === undefined) return { bucket: true, object: true };
    if (arn.resource.includes('/')) {
      cov.object = true;
    } else {
      cov.bucket = true;
      if (/[*?]/.test(arn.resource)) cov.object = true;
    }
  }
  return cov;
}

function checkResourceLevel(ctx: RuleContext, s: Statement): void {
  if (s.actionKey !== 'Action' || s.resourceKey !== 'Resource' || s.resources.length === 0) return;
  const cov = coverage(s.resources);
  const missing: Record<'bucket' | 'object', string[]> = { bucket: [], object: [] };
  for (const a of s.actions) {
    if (/[*?]/.test(a.value)) continue;
    const info = lookupAction(a.value);
    const level: ResourceLevel | undefined = info?.level;
    if (level === 'bucket' && !cov.bucket) missing.bucket.push(info?.name ?? a.value);
    if (level === 'object' && !cov.object) missing.object.push(info?.name ?? a.value);
  }
  const resPointer = childPointer(s.pointer, 'Resource');
  const first = s.resources[0]?.value ?? '';
  if (missing.bucket.length > 0) {
    const bucketArn = first.replace(/\/.*$/, '');
    ctx.report(
      'S3P008',
      resPointer,
      `${missing.bucket.join(', ')} ${missing.bucket.length > 1 ? 'apply' : 'applies'} to the bucket itself, but ${label(s)} only lists object ARNs; add "${bucketArn}" to Resource`,
      { sid: s.sid },
    );
  }
  if (missing.object.length > 0) {
    const objectArn = first.includes('/') ? first : `${first}/*`;
    ctx.report(
      'S3P008',
      resPointer,
      `${missing.object.join(', ')} ${missing.object.length > 1 ? 'apply' : 'applies'} to objects, but ${label(s)} only lists bucket ARNs; add "${objectArn}" to Resource`,
      { sid: s.sid },
    );
  }
}

// ---------------------------------------------------------------- conditions

function typeCompatible(keyType: OperatorType, opType: OperatorType): boolean {
  if (keyType === opType || opType === 'null') return true;
  if (keyType === 'arn' && opType === 'string') return true;
  if (keyType === 'string' && opType === 'arn') return true;
  if (keyType === 'date' && opType === 'numeric') return true;
  return false;
}

function checkConditions(ctx: RuleContext, s: Statement): void {
  const reportedOps = new Set<string>();
  for (const c of s.conditions) {
    const opPointer = c.pointer.slice(0, c.pointer.lastIndexOf('/'));
    if (!c.parsed) {
      if (!reportedOps.has(c.operator)) {
        reportedOps.add(c.operator);
        const bare = c.operator.replace(/^(ForAnyValue|ForAllValues):/, '');
        ctx.report(
          'S3P011',
          opPointer,
          `Unknown condition operator "${c.operator}"${didYouMean(bare, OPERATOR_NAMES)}`,
          { sid: s.sid },
        );
      }
      continue;
    }
    const lookup = lookupConditionKey(c.key, ctx.options.extraConditionKeys);
    if (lookup.status === 'unknown') {
      ctx.report(
        'S3P012',
        c.pointer,
        `Unknown condition key "${c.key}"${didYouMean(c.key, KNOWN_KEY_NAMES)}`,
        { sid: s.sid },
      );
    } else if (lookup.status === 'no-prefix') {
      const hint =
        didYouMean(`aws:${c.key}`, KNOWN_KEY_NAMES) || didYouMean(`s3:${c.key}`, KNOWN_KEY_NAMES);
      ctx.report(
        'S3P012',
        c.pointer,
        `Condition key "${c.key}" has no service prefix such as "aws:" or "s3:"${hint}`,
        { sid: s.sid },
      );
    } else if (lookup.status === 'known' && lookup.type) {
      if (!typeCompatible(lookup.type, c.parsed.type)) {
        ctx.report(
          'S3P012',
          c.pointer,
          `Condition key "${lookup.name}" holds ${lookup.type} values but is compared with ${c.parsed.base}`,
          { sid: s.sid },
        );
      }
    }
    if (c.parsed.type === 'bool' || c.parsed.type === 'null') {
      for (const v of c.values) {
        if (v !== true && v !== false && v !== 'true' && v !== 'false') {
          ctx.report(
            'S3P012',
            c.pointer,
            `${c.parsed.base} expects "true" or "false", got ${JSON.stringify(v)}`,
            { sid: s.sid },
          );
        }
      }
    }
    if (c.parsed.type === 'ip') checkCidrs(ctx, s, c, c.parsed);
  }
}

function checkCidrs(ctx: RuleContext, s: Statement, c: ConditionEntry, op: ParsedOperator): void {
  const widens = (s.effect === 'Allow' && !op.negated) || (s.effect === 'Deny' && op.negated);
  for (const v of c.values) {
    const text = String(v);
    const cidr = parseCidr(text);
    if (!cidr) {
      ctx.report('S3P013', c.pointer, `"${text}" is not a valid IP address or CIDR block`, {
        sid: s.sid,
        severity: 'error',
      });
      continue;
    }
    if (!widens) continue;
    const limit = cidr.version === 4 ? ctx.options.broadCidr.ipv4 : ctx.options.broadCidr.ipv6;
    if (cidr.prefix >= limit) continue;
    const effectText =
      s.effect === 'Deny'
        ? `the Deny in ${label(s)} applies only outside ${text}, which almost never matches`
        : `${label(s)} allows requests from ${text}`;
    ctx.report(
      'S3P013',
      c.pointer,
      `${op.base} ${text} covers ${describeSize(cidr)}; ${effectText}`,
      { sid: s.sid },
    );
  }
}

// ---------------------------------------------------------------- TLS

function checkTls(ctx: RuleContext, statements: Statement[]): void {
  const enforces = statements.some((s) => {
    if (s.effect !== 'Deny') return false;
    return s.conditions.some((c) => {
      if (!c.parsed) return false;
      const key = c.key.toLowerCase();
      if (key === 'aws:securetransport' && c.parsed.base === 'Bool') {
        return c.values.some((v) => v === false || v === 'false');
      }
      if (key === 's3:tlsversion' && c.parsed.base.startsWith('NumericLessThan')) return true;
      return false;
    });
  });
  if (enforces) return;
  ctx.report(
    'S3P007',
    '/Statement',
    'No statement denies requests where aws:SecureTransport is false, so plain HTTP access is allowed. Add a Deny for Principal "*" and "s3:*" with Condition {"Bool": {"aws:SecureTransport": "false"}}',
  );
}

// ---------------------------------------------------------------- conflicts

function scopeKey(s: Statement): string {
  return stableStringify({
    p: [s.principalKey ?? '', s.principal ?? null],
    r: [s.resourceKey ?? '', [...s.resources.map((r) => r.value)].sort()],
    c: s.condition ?? null,
    a: s.actionKey ?? '',
  });
}

function checkConflicts(ctx: RuleContext, statements: Statement[]): void {
  const groups = new Map<string, Statement[]>();
  for (const s of statements) {
    if (!s.effect || !s.actionKey) continue;
    const k = scopeKey(s);
    const list = groups.get(k) ?? [];
    list.push(s);
    groups.set(k, list);
  }
  for (const list of groups.values()) {
    for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        const a = list[i] as Statement;
        const b = list[j] as Statement;
        const actionsA = new Set(a.actions.map((x) => x.value.toLowerCase()));
        const shared = b.actions.filter((x) => actionsA.has(x.value.toLowerCase()));
        if (shared.length === 0) continue;
        const names = shared.map((x) => x.value).join(', ');
        if (a.effect !== b.effect) {
          const deny = a.effect === 'Deny' ? a : b;
          const allow = a.effect === 'Deny' ? b : a;
          ctx.report(
            'S3P014',
            allow.pointer,
            `${label(allow)} allows ${names}, but ${label(deny)} denies the same actions for the same principal and resources; the Allow has no effect`,
            { sid: allow.sid },
          );
        } else if (shared.length === a.actions.length && shared.length === b.actions.length) {
          ctx.report('S3P014', b.pointer, `${label(b)} duplicates ${label(a)}`, {
            sid: b.sid,
            severity: 'note',
          });
        }
      }
    }
  }
}
