import type { JsonValue } from './json.js';
import type { PolicyType, Severity, Target } from './types.js';

export interface ResolvedOptions {
  target: Target;
  policyType: PolicyType;
  versioning: boolean | undefined;
  extraActions: string[];
  extraConditionKeys: string[];
  broadCidr: { ipv4: number; ipv6: number };
}

export interface ReportExtra {
  /** Lower severity than the rule's default for this particular finding. */
  severity?: Severity;
  sid?: string;
}

export interface RuleContext {
  value: JsonValue;
  options: ResolvedOptions;
  report(ruleId: string, pointer: string, message: string, extra?: ReportExtra): void;
}
