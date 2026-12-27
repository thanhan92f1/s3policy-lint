/** Severity of a finding, aligned with SARIF result levels. */
export type Severity = 'error' | 'warning' | 'note';

/** Severity setting for a rule in a config file; `off` disables the rule. */
export type SeveritySetting = Severity | 'off';

/** Kind of document being linted. */
export type DocumentKind = 'policy' | 'lifecycle' | 'cors';

/** Storage backend the configuration is meant for. */
export type Target = 'aws' | 'minio' | 'ceph' | 'r2' | 'wasabi';

/** Whether a policy is attached to a bucket (has a Principal) or to an identity. */
export type PolicyType = 'auto' | 'bucket' | 'identity';

export interface Position {
  /** 1-based line. */
  line: number;
  /** 1-based column, counted in UTF-16 code units. */
  column: number;
}

export interface Finding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  message: string;
  /** JSON pointer into the (normalised) document. */
  pointer: string;
  /** Human-readable location inside the document (JSON pointer or XML path). */
  path: string;
  line: number;
  column: number;
  /** Statement Sid (policies) or rule ID (lifecycle / CORS), when known. */
  sid?: string;
  /** Set when a sidecar config entry suppressed this finding. */
  suppressed?: { reason: string };
}

export interface FileResult {
  file: string;
  kind: DocumentKind | 'unknown';
  findings: Finding[];
}

export interface LintOptions {
  /** Force the document kind instead of detecting it. */
  kind?: DocumentKind | 'auto';
  /** Storage backend; affects storage classes and MinIO-specific actions. Default `aws`. */
  target?: Target;
  /** Bucket vs identity policy. Default `auto` (bucket if any statement has a Principal). */
  policyType?: PolicyType;
  /**
   * Whether the bucket has versioning enabled. `undefined` means unknown: the
   * linter then infers it from noncurrent-version actions in the lifecycle config.
   */
  versioning?: boolean;
  /** Per-rule severity overrides, keyed by rule ID or rule name. */
  rules?: Record<string, SeveritySetting>;
  /** Additional action names (e.g. `s3:SomeNewAction`) to treat as known. */
  extraActions?: string[];
  /** Additional condition keys to treat as known. */
  extraConditionKeys?: string[];
  /** Shortest IP prefix lengths that are not considered overly broad. */
  broadCidr?: { ipv4?: number; ipv6?: number };
}
