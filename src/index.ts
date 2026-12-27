export { lintText, detectKind } from './lint.js';
export { RULES, findRule, type RuleMeta } from './rules.js';
export {
  applyIgnores,
  globToRegExp,
  optionsFromConfig,
  parseConfig,
  ConfigError,
  CONFIG_FILE_NAME,
  type Config,
  type IgnoreEntry,
} from './config.js';
export { formatText } from './format/text.js';
export { formatJson } from './format/json.js';
export { formatSarif, buildSarif } from './format/sarif.js';
export { summarize, type Summary } from './format/summary.js';
export { runCli, exitCode, type CliIo } from './cli.js';
export { VERSION } from './version.js';
export type {
  DocumentKind,
  FileResult,
  Finding,
  LintOptions,
  PolicyType,
  Position,
  Severity,
  SeveritySetting,
  Target,
} from './types.js';
