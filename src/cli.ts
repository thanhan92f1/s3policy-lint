import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  applyIgnores,
  CONFIG_FILE_NAME,
  ConfigError,
  FAIL_ON,
  KINDS,
  optionsFromConfig,
  parseConfig,
  POLICY_TYPES,
  TARGETS,
  type Config,
} from './config.js';
import { formatJson } from './format/json.js';
import { formatSarif } from './format/sarif.js';
import { formatText } from './format/text.js';
import { lintText, severityRank } from './lint.js';
import { findRule, RULES } from './rules.js';
import type { FileResult, LintOptions, Severity, SeveritySetting } from './types.js';
import { VERSION } from './version.js';

export const EXIT_OK = 0;
export const EXIT_USAGE = 64;
export const EXIT_NO_INPUT = 66;

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
  readStdin(): Promise<string>;
  cwd: string;
}

const HELP = `Usage: s3policy-lint [options] <file|directory|->...

Lint S3 bucket policies, IAM policies, lifecycle and CORS configurations
(JSON, or XML as returned by the S3 API). Directories are searched for
*.json and *.xml files; files that are not S3 documents are skipped.

Options:
  -f, --format <fmt>        text (default), json or sarif
  -o, --output <file>       write the report to a file instead of stdout
  -t, --target <target>     aws (default), minio, ceph, r2 or wasabi
  -k, --kind <kind>         auto (default), policy, lifecycle or cors
      --policy-type <type>  auto (default), bucket or identity
      --versioned           the bucket has versioning enabled
      --unversioned         the bucket has versioning disabled
      --fail-on <level>     error, warning (default), note or none
      --rule <id=level>     override a rule: error, warning, note or off
  -c, --config <file>       config file (default: ./${CONFIG_FILE_NAME} if present)
      --no-config           do not read a config file
      --list-rules          print the rule table and exit
  -v, --version             print the version and exit
  -h, --help                print this help and exit

Exit status: 0 = nothing at or above --fail-on, 1 = worst finding is a note,
2 = worst is a warning, 3 = worst is an error, 64 = usage error, 66 = input
file missing or unreadable.
`;

class UsageError extends Error {}

function pick<T extends string>(
  v: string | undefined,
  allowed: readonly T[],
  flag: string,
): T | undefined {
  if (v === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(v)) {
    throw new UsageError(`${flag} must be one of ${allowed.join(', ')}`);
  }
  return v as T;
}

function toPosix(p: string): string {
  return p.replace(/\\/g, '/');
}

function walk(dir: string, out: string[]): void {
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  for (const e of entries) {
    if (e.name.startsWith('.') || e.name === 'node_modules') continue;
    const full = join(dir, e.name);
    if (e.isDirectory()) walk(full, out);
    else if (e.isFile() && /\.(json|xml)$/i.test(e.name)) out.push(full);
  }
}

function listRules(): string {
  const rows = RULES.map(
    (r) =>
      `${r.id.padEnd(8)}${r.name.padEnd(32)}${r.kind.padEnd(11)}${r.severity.padEnd(9)}${r.description}`,
  );
  return `${'ID'.padEnd(8)}${'NAME'.padEnd(32)}${'KIND'.padEnd(11)}${'LEVEL'.padEnd(9)}DESCRIPTION\n${rows.join('\n')}\n`;
}

/** Runs the command line interface and returns the process exit code. */
export async function runCli(argv: string[], io: CliIo): Promise<number> {
  try {
    return await main(argv, io);
  } catch (err) {
    if (err instanceof UsageError || err instanceof ConfigError) {
      io.stderr(`s3policy-lint: ${err.message}\n`);
      return EXIT_USAGE;
    }
    if (
      err instanceof TypeError &&
      'code' in err &&
      String(err.code).startsWith('ERR_PARSE_ARGS')
    ) {
      io.stderr(`s3policy-lint: ${err.message}\nTry --help.\n`);
      return EXIT_USAGE;
    }
    throw err;
  }
}

async function main(argv: string[], io: CliIo): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      format: { type: 'string', short: 'f' },
      output: { type: 'string', short: 'o' },
      target: { type: 'string', short: 't' },
      kind: { type: 'string', short: 'k' },
      'policy-type': { type: 'string' },
      versioned: { type: 'boolean' },
      unversioned: { type: 'boolean' },
      'fail-on': { type: 'string' },
      rule: { type: 'string', multiple: true },
      config: { type: 'string', short: 'c' },
      'no-config': { type: 'boolean' },
      'list-rules': { type: 'boolean' },
      version: { type: 'boolean', short: 'v' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  if (values.help) {
    io.stdout(HELP);
    return EXIT_OK;
  }
  if (values.version) {
    io.stdout(`${VERSION}\n`);
    return EXIT_OK;
  }
  if (values['list-rules']) {
    io.stdout(listRules());
    return EXIT_OK;
  }
  if (positionals.length === 0)
    throw new UsageError('no input files (use - for stdin); see --help');

  const format = pick(values.format, ['text', 'json', 'sarif'] as const, '--format') ?? 'text';
  if (values.versioned && values.unversioned) {
    throw new UsageError('--versioned and --unversioned are mutually exclusive');
  }

  // Config file.
  let config: Config = {};
  let configDir = io.cwd;
  if (values.config && values['no-config']) {
    throw new UsageError('--config and --no-config are mutually exclusive');
  }
  if (!values['no-config']) {
    const path = values.config ? resolve(io.cwd, values.config) : join(io.cwd, CONFIG_FILE_NAME);
    if (values.config && !existsSync(path)) {
      io.stderr(`s3policy-lint: config file not found: ${values.config}\n`);
      return EXIT_NO_INPUT;
    }
    if (existsSync(path)) {
      config = parseConfig(readFileSync(path, 'utf8'), toPosix(relative(io.cwd, path)) || path);
      configDir = dirname(path);
    }
  }

  const explicit: LintOptions = {};
  const kind = pick(values.kind, KINDS, '--kind');
  if (kind) explicit.kind = kind;
  const target = pick(values.target, TARGETS, '--target');
  if (target) explicit.target = target;
  const policyType = pick(values['policy-type'], POLICY_TYPES, '--policy-type');
  if (policyType) explicit.policyType = policyType;
  if (values.versioned) explicit.versioning = true;
  if (values.unversioned) explicit.versioning = false;
  if (values.rule) {
    const rules: Record<string, SeveritySetting> = {};
    for (const spec of values.rule) {
      const m = /^([^=]+)=(error|warning|note|off)$/.exec(spec);
      if (!m) throw new UsageError(`--rule expects <id>=<error|warning|note|off>, got "${spec}"`);
      const id = m[1] as string;
      if (!findRule(id)) throw new UsageError(`--rule: unknown rule "${id}"`);
      rules[id] = m[2] as SeveritySetting;
    }
    explicit.rules = rules;
  }
  const failOn = pick(values['fail-on'], FAIL_ON, '--fail-on') ?? config.failOn ?? 'warning';
  const options = optionsFromConfig(config, explicit);

  // Inputs.
  const inputs: { path: string; fromDir: boolean }[] = [];
  for (const p of positionals) {
    if (p === '-') {
      inputs.push({ path: '-', fromDir: false });
      continue;
    }
    const abs = resolve(io.cwd, p);
    if (!existsSync(abs)) {
      io.stderr(`s3policy-lint: no such file or directory: ${p}\n`);
      return EXIT_NO_INPUT;
    }
    if (statSync(abs).isDirectory()) {
      const found: string[] = [];
      walk(abs, found);
      for (const f of found) inputs.push({ path: f, fromDir: true });
    } else {
      inputs.push({ path: abs, fromDir: false });
    }
  }

  const results: FileResult[] = [];
  for (const input of inputs) {
    let text: string;
    let display: string;
    if (input.path === '-') {
      text = await io.readStdin();
      display = '<stdin>';
    } else {
      try {
        text = readFileSync(input.path, 'utf8');
      } catch (err) {
        io.stderr(`s3policy-lint: cannot read ${input.path}: ${(err as Error).message}\n`);
        return EXIT_NO_INPUT;
      }
      display = toPosix(relative(io.cwd, input.path)) || input.path;
    }
    const result = lintText(text, options, display);
    if (
      input.fromDir &&
      result.kind === 'unknown' &&
      result.findings.every((f) => f.ruleId === 'S3X002')
    ) {
      continue;
    }
    const rel = input.path === '-' ? display : toPosix(relative(configDir, input.path));
    applyIgnores(result, config.ignore ?? [], rel);
    results.push(result);
  }

  const report =
    format === 'json'
      ? formatJson(results)
      : format === 'sarif'
        ? formatSarif(results)
        : formatText(results);
  if (values.output) writeFileSync(resolve(io.cwd, values.output), report);
  else io.stdout(report);

  return exitCode(results, failOn);
}

/** Exit code for a set of results: 0 below the threshold, else 1/2/3 by worst severity. */
export function exitCode(results: readonly FileResult[], failOn: Severity | 'none'): number {
  let worst = 0;
  for (const r of results) {
    for (const f of r.findings) {
      if (!f.suppressed) worst = Math.max(worst, severityRank(f.severity));
    }
  }
  if (failOn === 'none' || worst < severityRank(failOn)) return EXIT_OK;
  return worst;
}
