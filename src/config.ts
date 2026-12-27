import { isObject, parseJson, type JsonValue } from './json.js';
import { findRule } from './rules.js';
import type {
  DocumentKind,
  FileResult,
  LintOptions,
  PolicyType,
  Severity,
  SeveritySetting,
  Target,
} from './types.js';

/** Name of the sidecar config file looked up in the working directory. */
export const CONFIG_FILE_NAME = '.s3policy-lint.json';

export interface IgnoreEntry {
  /** Rule ID or name, or "*" for every rule. */
  rule: string;
  /** Glob(s) relative to the config file; omit to match every file. */
  files?: string[];
  /** Only findings in the statement with this Sid (or lifecycle/CORS rule ID). */
  sid?: string;
  /** Only findings at or below this JSON pointer. */
  pointer?: string;
  /** Why the finding is acceptable; shown in JSON and SARIF output. */
  reason?: string;
}

export interface Config {
  kind?: DocumentKind | 'auto';
  target?: Target;
  policyType?: PolicyType;
  versioning?: boolean;
  failOn?: Severity | 'none';
  rules?: Record<string, SeveritySetting>;
  extraActions?: string[];
  extraConditionKeys?: string[];
  broadCidr?: { ipv4?: number; ipv6?: number };
  ignore?: IgnoreEntry[];
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

export const TARGETS: readonly Target[] = ['aws', 'minio', 'ceph', 'r2', 'wasabi'];
export const KINDS: readonly (DocumentKind | 'auto')[] = ['auto', 'policy', 'lifecycle', 'cors'];
export const POLICY_TYPES: readonly PolicyType[] = ['auto', 'bucket', 'identity'];
export const FAIL_ON: readonly (Severity | 'none')[] = ['error', 'warning', 'note', 'none'];
const SETTINGS: readonly SeveritySetting[] = ['error', 'warning', 'note', 'off'];

function oneOf<T extends string>(v: JsonValue, allowed: readonly T[], what: string): T {
  if (typeof v !== 'string' || !(allowed as readonly string[]).includes(v)) {
    throw new ConfigError(`${what} must be one of ${allowed.join(', ')}`);
  }
  return v as T;
}

function stringArray(v: JsonValue, what: string): string[] {
  if (typeof v === 'string') return [v];
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) {
    throw new ConfigError(`${what} must be a string or an array of strings`);
  }
  return v as string[];
}

function prefixLength(v: JsonValue | undefined, max: number, what: string): number | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > max) {
    throw new ConfigError(`${what} must be an integer between 0 and ${max}`);
  }
  return v;
}

/** Parses and validates the sidecar config file. */
export function parseConfig(text: string, source = CONFIG_FILE_NAME): Config {
  let value: JsonValue;
  try {
    value = parseJson(text).value;
  } catch (err) {
    throw new ConfigError(`${source}: ${(err as Error).message}`);
  }
  if (!isObject(value)) throw new ConfigError(`${source}: the config must be a JSON object`);
  const cfg: Config = {};
  try {
    for (const [key, v] of Object.entries(value)) {
      switch (key) {
        case '$schema':
          break;
        case 'kind':
          cfg.kind = oneOf(v, KINDS, 'kind');
          break;
        case 'target':
          cfg.target = oneOf(v, TARGETS, 'target');
          break;
        case 'policyType':
          cfg.policyType = oneOf(v, POLICY_TYPES, 'policyType');
          break;
        case 'failOn':
          cfg.failOn = oneOf(v, FAIL_ON, 'failOn');
          break;
        case 'versioning':
          if (typeof v !== 'boolean') throw new ConfigError('versioning must be true or false');
          cfg.versioning = v;
          break;
        case 'extraActions':
          cfg.extraActions = stringArray(v, 'extraActions');
          break;
        case 'extraConditionKeys':
          cfg.extraConditionKeys = stringArray(v, 'extraConditionKeys');
          break;
        case 'broadCidr': {
          if (!isObject(v)) throw new ConfigError('broadCidr must be an object');
          const ipv4 = prefixLength(v.ipv4, 32, 'broadCidr.ipv4');
          const ipv6 = prefixLength(v.ipv6, 128, 'broadCidr.ipv6');
          cfg.broadCidr = {};
          if (ipv4 !== undefined) cfg.broadCidr.ipv4 = ipv4;
          if (ipv6 !== undefined) cfg.broadCidr.ipv6 = ipv6;
          break;
        }
        case 'rules': {
          if (!isObject(v)) throw new ConfigError('rules must be an object');
          const rules: Record<string, SeveritySetting> = {};
          for (const [id, sev] of Object.entries(v)) {
            if (!findRule(id)) throw new ConfigError(`rules: unknown rule "${id}"`);
            rules[id] = oneOf(sev, SETTINGS, `rules.${id}`);
          }
          cfg.rules = rules;
          break;
        }
        case 'ignore':
          cfg.ignore = parseIgnores(v);
          break;
        default:
          throw new ConfigError(`unknown option "${key}"`);
      }
    }
  } catch (err) {
    if (err instanceof ConfigError) throw new ConfigError(`${source}: ${err.message}`);
    throw err;
  }
  return cfg;
}

function parseIgnores(v: JsonValue): IgnoreEntry[] {
  if (!Array.isArray(v)) throw new ConfigError('ignore must be an array');
  return v.map((item, i) => {
    const where = `ignore[${i}]`;
    if (!isObject(item)) throw new ConfigError(`${where} must be an object`);
    const entry: IgnoreEntry = { rule: '' };
    for (const [k, val] of Object.entries(item)) {
      if (k === 'rule') {
        if (typeof val !== 'string') throw new ConfigError(`${where}.rule must be a string`);
        if (val !== '*' && !findRule(val)) {
          throw new ConfigError(`${where}.rule: unknown rule "${val}"`);
        }
        entry.rule = val;
      } else if (k === 'files') {
        entry.files = stringArray(val, `${where}.files`);
      } else if (k === 'sid' || k === 'pointer' || k === 'reason') {
        if (typeof val !== 'string') throw new ConfigError(`${where}.${k} must be a string`);
        entry[k] = val;
      } else {
        throw new ConfigError(`${where}: unknown key "${k}"`);
      }
    }
    if (entry.rule === '') throw new ConfigError(`${where} needs a "rule"`);
    return entry;
  });
}

/** Converts a glob (`*`, `**`, `?`) to an anchored regular expression. */
export function globToRegExp(glob: string): RegExp {
  let re = '';
  const g = glob.replace(/\\/g, '/').replace(/^\.\//, '');
  for (let i = 0; i < g.length; i++) {
    const c = g[i] as string;
    if (c === '*') {
      if (g[i + 1] === '*') {
        if (g[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${re}$`);
}

/**
 * Marks findings matched by an ignore entry as suppressed. `relPath` is the
 * linted file's path relative to the config file, with forward slashes.
 */
export function applyIgnores(
  result: FileResult,
  ignores: readonly IgnoreEntry[],
  relPath: string,
): void {
  if (ignores.length === 0) return;
  const compiled = ignores.map((e) => ({
    entry: e,
    rule: e.rule === '*' ? undefined : findRule(e.rule),
    files: e.files?.map(globToRegExp),
  }));
  for (const f of result.findings) {
    for (const { entry, rule, files } of compiled) {
      if (rule && rule.id !== f.ruleId) continue;
      if (files && !files.some((re) => re.test(relPath))) continue;
      if (entry.sid !== undefined && entry.sid !== f.sid) continue;
      if (
        entry.pointer !== undefined &&
        f.pointer !== entry.pointer &&
        !f.pointer.startsWith(`${entry.pointer}/`)
      ) {
        continue;
      }
      f.suppressed = { reason: entry.reason ?? '' };
      break;
    }
  }
}

/** Merges config file values into lint options (explicit options win). */
export function optionsFromConfig(cfg: Config, explicit: LintOptions = {}): LintOptions {
  const out: LintOptions = {};
  const kind = explicit.kind ?? cfg.kind;
  if (kind !== undefined) out.kind = kind;
  const target = explicit.target ?? cfg.target;
  if (target !== undefined) out.target = target;
  const policyType = explicit.policyType ?? cfg.policyType;
  if (policyType !== undefined) out.policyType = policyType;
  const versioning = explicit.versioning ?? cfg.versioning;
  if (versioning !== undefined) out.versioning = versioning;
  const rules = { ...cfg.rules, ...explicit.rules };
  if (Object.keys(rules).length > 0) out.rules = rules;
  const extraActions = [...(cfg.extraActions ?? []), ...(explicit.extraActions ?? [])];
  if (extraActions.length > 0) out.extraActions = extraActions;
  const keys = [...(cfg.extraConditionKeys ?? []), ...(explicit.extraConditionKeys ?? [])];
  if (keys.length > 0) out.extraConditionKeys = keys;
  const broad = { ...cfg.broadCidr, ...explicit.broadCidr };
  if (Object.keys(broad).length > 0) out.broadCidr = broad;
  return out;
}
