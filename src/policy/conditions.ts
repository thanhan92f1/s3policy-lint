/** IAM condition operators and the condition keys S3 understands. */

export type OperatorType =
  'string' | 'numeric' | 'date' | 'bool' | 'binary' | 'ip' | 'arn' | 'null';

const OPERATORS: Record<string, OperatorType> = {
  StringEquals: 'string',
  StringNotEquals: 'string',
  StringEqualsIgnoreCase: 'string',
  StringNotEqualsIgnoreCase: 'string',
  StringLike: 'string',
  StringNotLike: 'string',
  NumericEquals: 'numeric',
  NumericNotEquals: 'numeric',
  NumericLessThan: 'numeric',
  NumericLessThanEquals: 'numeric',
  NumericGreaterThan: 'numeric',
  NumericGreaterThanEquals: 'numeric',
  DateEquals: 'date',
  DateNotEquals: 'date',
  DateLessThan: 'date',
  DateLessThanEquals: 'date',
  DateGreaterThan: 'date',
  DateGreaterThanEquals: 'date',
  Bool: 'bool',
  BinaryEquals: 'binary',
  IpAddress: 'ip',
  NotIpAddress: 'ip',
  ArnEquals: 'arn',
  ArnLike: 'arn',
  ArnNotEquals: 'arn',
  ArnNotLike: 'arn',
  Null: 'null',
};

export const OPERATOR_NAMES = Object.keys(OPERATORS);

export interface ParsedOperator {
  base: string;
  type: OperatorType;
  ifExists: boolean;
  setQualifier?: 'ForAnyValue' | 'ForAllValues';
  /** True for operators that match when the value is NOT in the list. */
  negated: boolean;
}

/** Parses `ForAnyValue:StringLikeIfExists` and friends; undefined if invalid. */
export function parseOperator(op: string): ParsedOperator | undefined {
  let rest = op;
  let setQualifier: ParsedOperator['setQualifier'];
  const q = /^(ForAnyValue|ForAllValues):(.+)$/.exec(rest);
  if (q) {
    setQualifier = q[1] as 'ForAnyValue' | 'ForAllValues';
    rest = q[2] as string;
  }
  let ifExists = false;
  if (rest.endsWith('IfExists') && rest !== 'IfExists') {
    ifExists = true;
    rest = rest.slice(0, -'IfExists'.length);
  }
  const type = OPERATORS[rest];
  if (!type || !Object.prototype.hasOwnProperty.call(OPERATORS, rest)) return undefined;
  if (ifExists && rest === 'Null') return undefined;
  const negated = /Not/.test(rest);
  return setQualifier
    ? { base: rest, type, ifExists, setQualifier, negated }
    : { base: rest, type, ifExists, negated };
}

/** Global condition keys (aws:*) with their value type. */
const GLOBAL_KEYS: Record<string, OperatorType> = {
  'aws:CalledVia': 'string',
  'aws:CalledViaFirst': 'string',
  'aws:CalledViaLast': 'string',
  'aws:CurrentTime': 'date',
  'aws:EpochTime': 'date',
  'aws:Ec2InstanceSourcePrivateIPv4': 'ip',
  'aws:Ec2InstanceSourceVpc': 'string',
  'aws:FederatedProvider': 'string',
  'aws:MultiFactorAuthAge': 'numeric',
  'aws:MultiFactorAuthPresent': 'bool',
  'aws:PrincipalAccount': 'string',
  'aws:PrincipalArn': 'arn',
  'aws:PrincipalIsAWSService': 'bool',
  'aws:PrincipalOrgID': 'string',
  'aws:PrincipalOrgPaths': 'string',
  'aws:PrincipalServiceName': 'string',
  'aws:PrincipalServiceNamesList': 'string',
  'aws:PrincipalType': 'string',
  'aws:Referer': 'string',
  'aws:RequestedRegion': 'string',
  'aws:ResourceAccount': 'string',
  'aws:ResourceOrgID': 'string',
  'aws:ResourceOrgPaths': 'string',
  'aws:SecureTransport': 'bool',
  'aws:SourceAccount': 'string',
  'aws:SourceArn': 'arn',
  'aws:SourceIdentity': 'string',
  'aws:SourceIp': 'ip',
  'aws:SourceOrgID': 'string',
  'aws:SourceOrgPaths': 'string',
  'aws:SourceVpc': 'string',
  'aws:SourceVpcArn': 'arn',
  'aws:SourceVpce': 'string',
  'aws:TagKeys': 'string',
  'aws:TokenIssueTime': 'date',
  'aws:UserAgent': 'string',
  'aws:userid': 'string',
  'aws:username': 'string',
  'aws:ViaAWSService': 'bool',
  'aws:VpcSourceIp': 'ip',
  // MinIO additions.
  'aws:groups': 'string',
};

/** S3 service-specific condition keys. */
const S3_KEYS: Record<string, OperatorType> = {
  's3:AccessGrantsInstanceArn': 'arn',
  's3:AccessPointNetworkOrigin': 'string',
  's3:authType': 'string',
  's3:DataAccessPointAccount': 'string',
  's3:DataAccessPointArn': 'string',
  's3:delimiter': 'string',
  's3:ExistingJobOperation': 'string',
  's3:ExistingJobPriority': 'numeric',
  's3:if-match': 'string',
  's3:if-none-match': 'string',
  's3:JobSuspendedCause': 'string',
  's3:LocationConstraint': 'string',
  's3:max-keys': 'numeric',
  's3:object-lock-legal-hold': 'string',
  's3:object-lock-mode': 'string',
  's3:object-lock-remaining-retention-days': 'numeric',
  's3:object-lock-retain-until-date': 'date',
  's3:prefix': 'string',
  's3:RequestJobOperation': 'string',
  's3:RequestJobPriority': 'numeric',
  's3:RequestObjectTagKeys': 'string',
  's3:ResourceAccount': 'string',
  's3:signatureAge': 'numeric',
  's3:signatureversion': 'string',
  's3:TlsVersion': 'numeric',
  's3:VersionId': 'string',
  's3:x-amz-acl': 'string',
  's3:x-amz-content-sha256': 'string',
  's3:x-amz-copy-source': 'string',
  's3:x-amz-grant-full-control': 'string',
  's3:x-amz-grant-read': 'string',
  's3:x-amz-grant-read-acp': 'string',
  's3:x-amz-grant-write': 'string',
  's3:x-amz-grant-write-acp': 'string',
  's3:x-amz-metadata-directive': 'string',
  's3:x-amz-object-ownership': 'string',
  's3:x-amz-server-side-encryption': 'string',
  's3:x-amz-server-side-encryption-aws-kms-key-id': 'arn',
  's3:x-amz-server-side-encryption-customer-algorithm': 'string',
  's3:x-amz-storage-class': 'string',
  's3:x-amz-website-redirect-location': 'string',
};

/** Keys that take a tag name or similar suffix after the slash. */
const PREFIX_KEYS = [
  'aws:PrincipalTag/',
  'aws:RequestTag/',
  'aws:ResourceTag/',
  's3:ExistingObjectTag/',
  's3:RequestObjectTag/',
];

const knownKeys = new Map<string, { name: string; type: OperatorType }>();
for (const [k, t] of Object.entries({ ...GLOBAL_KEYS, ...S3_KEYS })) {
  knownKeys.set(k.toLowerCase(), { name: k, type: t });
}

export const KNOWN_KEY_NAMES: readonly string[] = [
  ...Object.keys(GLOBAL_KEYS),
  ...Object.keys(S3_KEYS),
  ...PREFIX_KEYS,
];

export type KeyLookup =
  | { status: 'known'; name: string; type: OperatorType | undefined }
  | { status: 'unknown' }
  | { status: 'no-prefix' }
  | { status: 'foreign' };

/**
 * Classifies a condition key. Keys are case-insensitive in IAM. Keys of other
 * services (kms:, sts:, ldap:, jwt: ...) are not checked.
 */
export function lookupConditionKey(key: string, extra: readonly string[] = []): KeyLookup {
  const lower = key.toLowerCase();
  const hit = knownKeys.get(lower);
  if (hit) return { status: 'known', name: hit.name, type: hit.type };
  for (const p of PREFIX_KEYS) {
    if (lower.startsWith(p.toLowerCase()) && lower.length > p.length) {
      return { status: 'known', name: key, type: 'string' };
    }
  }
  if (extra.some((e) => e.toLowerCase() === lower)) {
    return { status: 'known', name: key, type: undefined };
  }
  const colon = key.indexOf(':');
  if (colon <= 0) return { status: 'no-prefix' };
  const service = lower.slice(0, colon);
  if (service === 'aws' || service === 's3') return { status: 'unknown' };
  return { status: 'foreign' };
}

/**
 * Keys whose presence in an Allow statement restricts who can use it. Used by
 * the public-access rule. aws:Referer and aws:UserAgent are spoofable and
 * aws:SecureTransport limits only the transport, so they do not count.
 */
export const RESTRICTING_KEYS = new Set(
  [
    'aws:SourceIp',
    'aws:VpcSourceIp',
    'aws:SourceVpc',
    'aws:SourceVpce',
    'aws:SourceVpcArn',
    'aws:PrincipalOrgID',
    'aws:PrincipalOrgPaths',
    'aws:PrincipalAccount',
    'aws:PrincipalArn',
    'aws:PrincipalIsAWSService',
    'aws:PrincipalServiceName',
    'aws:SourceAccount',
    'aws:SourceArn',
    'aws:SourceOrgID',
    'aws:SourceOrgPaths',
    'aws:userid',
    'aws:username',
    's3:DataAccessPointAccount',
    's3:DataAccessPointArn',
  ].map((k) => k.toLowerCase()),
);
