import type { DocumentKind, Severity } from './types.js';

export interface RuleMeta {
  id: string;
  name: string;
  /** Document kind the rule applies to; `any` for parse-level rules. */
  kind: DocumentKind | 'any';
  /** Highest severity the rule reports (some rules pick a lower one per finding). */
  severity: Severity;
  description: string;
}

export const RULES: readonly RuleMeta[] = [
  {
    id: 'S3X001',
    name: 'parse-error',
    kind: 'any',
    severity: 'error',
    description: 'The file is not valid JSON or XML.',
  },
  {
    id: 'S3X002',
    name: 'unknown-document',
    kind: 'any',
    severity: 'error',
    description: 'The document is not recognisable as a policy, lifecycle or CORS configuration.',
  },
  {
    id: 'S3X003',
    name: 'duplicate-key',
    kind: 'any',
    severity: 'warning',
    description: 'A JSON object repeats a key; most parsers silently keep only the last value.',
  },
  {
    id: 'S3P001',
    name: 'policy-grammar',
    kind: 'policy',
    severity: 'error',
    description:
      'Policy grammar violation: unknown elements, wrong types, missing Effect/Action/Resource, conflicting elements, duplicate Sid.',
  },
  {
    id: 'S3P002',
    name: 'policy-version',
    kind: 'policy',
    severity: 'warning',
    description:
      'Version is missing or 2008-10-17; use 2012-10-17 so policy variables such as ${aws:username} work.',
  },
  {
    id: 'S3P003',
    name: 'public-access',
    kind: 'policy',
    severity: 'error',
    description:
      'Allow for Principal "*" without a restricting condition. Error for write/permission actions, warning for read and list.',
  },
  {
    id: 'S3P004',
    name: 'wildcard-action',
    kind: 'policy',
    severity: 'warning',
    description:
      'Allow with "s3:*" or "*" (warning) or a partial wildcard such as "s3:Put*" (note).',
  },
  {
    id: 'S3P005',
    name: 'allow-not-principal',
    kind: 'policy',
    severity: 'error',
    description: 'Allow combined with NotPrincipal grants access to everyone except the listed principals.',
  },
  {
    id: 'S3P006',
    name: 'allow-not-action',
    kind: 'policy',
    severity: 'warning',
    description:
      'Allow combined with NotAction or NotResource grants everything not listed, including future actions.',
  },
  {
    id: 'S3P007',
    name: 'missing-tls-deny',
    kind: 'policy',
    severity: 'warning',
    description:
      'Bucket policy has no Deny statement for aws:SecureTransport = false, so plain HTTP requests are allowed.',
  },
  {
    id: 'S3P008',
    name: 'resource-level-mismatch',
    kind: 'policy',
    severity: 'warning',
    description:
      'Bucket-level actions (e.g. s3:ListBucket) only on object ARNs (bucket/*) or object-level actions only on bucket ARNs.',
  },
  {
    id: 'S3P009',
    name: 'invalid-resource',
    kind: 'policy',
    severity: 'error',
    description:
      'Resource is not an ARN, uses s3:// syntax, has an invalid bucket name, or a bucket policy covers several buckets.',
  },
  {
    id: 'S3P010',
    name: 'unknown-action',
    kind: 'policy',
    severity: 'warning',
    description:
      'Action is not a known S3 action (typo or unsupported), or is MinIO-specific while the target is not MinIO.',
  },
  {
    id: 'S3P011',
    name: 'unknown-condition-operator',
    kind: 'policy',
    severity: 'error',
    description: 'Condition operator is not a valid IAM condition operator.',
  },
  {
    id: 'S3P012',
    name: 'unknown-condition-key',
    kind: 'policy',
    severity: 'warning',
    description:
      'Condition key is misspelled or unknown, or used with an operator of the wrong type.',
  },
  {
    id: 'S3P013',
    name: 'broad-cidr',
    kind: 'policy',
    severity: 'warning',
    description:
      'IP condition with an overly broad CIDR (shorter than /8 for IPv4 or /32 for IPv6) or an invalid address.',
  },
  {
    id: 'S3P014',
    name: 'conflicting-statements',
    kind: 'policy',
    severity: 'warning',
    description:
      'Allow and Deny statements cover the same principal, actions and resources (warning), or a statement is duplicated (note).',
  },
  {
    id: 'S3L001',
    name: 'lifecycle-grammar',
    kind: 'lifecycle',
    severity: 'error',
    description:
      'Lifecycle grammar violation: missing Status/Filter, no action, invalid filter combination, duplicate ID.',
  },
  {
    id: 'S3L002',
    name: 'missing-abort-multipart',
    kind: 'lifecycle',
    severity: 'warning',
    description:
      'No enabled rule has AbortIncompleteMultipartUpload; abandoned multipart uploads are billed forever.',
  },
  {
    id: 'S3L003',
    name: 'missing-noncurrent-expiration',
    kind: 'lifecycle',
    severity: 'warning',
    description:
      'Expiration on a versioned bucket without NoncurrentVersionExpiration; expired objects become noncurrent versions and are kept.',
  },
  {
    id: 'S3L004',
    name: 'overlapping-filters',
    kind: 'lifecycle',
    severity: 'warning',
    description: 'Two enabled rules match overlapping objects and define the same kind of action.',
  },
  {
    id: 'S3L005',
    name: 'invalid-days',
    kind: 'lifecycle',
    severity: 'error',
    description:
      'Days value is zero, negative or not an integer, or a transition to an IA class happens before 30 days.',
  },
  {
    id: 'S3L006',
    name: 'unsupported-storage-class',
    kind: 'lifecycle',
    severity: 'error',
    description:
      'Transition or feature not supported by the selected target (--target aws|minio|ceph|r2|wasabi).',
  },
  {
    id: 'S3C001',
    name: 'cors-grammar',
    kind: 'cors',
    severity: 'error',
    description:
      'CORS grammar violation: missing AllowedMethods/AllowedOrigins, invalid method, bad MaxAgeSeconds, too many rules.',
  },
  {
    id: 'S3C002',
    name: 'wildcard-origin-write',
    kind: 'cors',
    severity: 'error',
    description:
      'AllowedOrigin "*" combined with DELETE (error) or PUT/POST (warning) lets any website issue writes.',
  },
  {
    id: 'S3C003',
    name: 'wildcard-headers-many-methods',
    kind: 'cors',
    severity: 'warning',
    description:
      'AllowedHeader "*" combined with three or more methods including a write method.',
  },
  {
    id: 'S3C004',
    name: 'insecure-origin',
    kind: 'cors',
    severity: 'note',
    description: 'AllowedOrigin uses plain http:// for a non-local host.',
  },
];

const byKey = new Map<string, RuleMeta>();
for (const r of RULES) {
  byKey.set(r.id, r);
  byKey.set(r.name, r);
}

/** Look a rule up by ID (`S3P003`) or name (`public-access`). */
export function findRule(idOrName: string): RuleMeta | undefined {
  return byKey.get(idOrName);
}

export function ruleById(id: string): RuleMeta {
  const r = byKey.get(id);
  if (!r) throw new Error(`internal error: unknown rule ${id}`);
  return r;
}
