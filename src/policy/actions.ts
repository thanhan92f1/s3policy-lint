/**
 * Built-in catalogue of S3 actions, grouped by the resource type they apply to.
 * Compiled by hand from the public "Actions, resources, and condition keys for
 * Amazon S3" reference. It cannot be exhaustive; unknown actions are reported
 * as warnings and can be allow-listed with `extraActions` in the config file.
 */

export type ResourceLevel = 'bucket' | 'object' | 'other';

const OBJECT_ACTIONS = [
  'AbortMultipartUpload',
  'BypassGovernanceRetention',
  'DeleteObject',
  'DeleteObjectTagging',
  'DeleteObjectVersion',
  'DeleteObjectVersionTagging',
  'GetObject',
  'GetObjectAcl',
  'GetObjectAttributes',
  'GetObjectLegalHold',
  'GetObjectRetention',
  'GetObjectTagging',
  'GetObjectTorrent',
  'GetObjectVersion',
  'GetObjectVersionAcl',
  'GetObjectVersionAttributes',
  'GetObjectVersionForReplication',
  'GetObjectVersionTagging',
  'GetObjectVersionTorrent',
  'InitiateReplication',
  'ListMultipartUploadParts',
  'ObjectOwnerOverrideToBucketOwner',
  'PutObject',
  'PutObjectAcl',
  'PutObjectLegalHold',
  'PutObjectRetention',
  'PutObjectTagging',
  'PutObjectVersionAcl',
  'PutObjectVersionTagging',
  'ReplicateDelete',
  'ReplicateObject',
  'ReplicateTags',
  'RestoreObject',
];

const BUCKET_ACTIONS = [
  'CreateBucket',
  'CreateBucketMetadataTableConfiguration',
  'DeleteBucket',
  'DeleteBucketMetadataTableConfiguration',
  'DeleteBucketPolicy',
  'DeleteBucketWebsite',
  'GetAccelerateConfiguration',
  'GetAnalyticsConfiguration',
  'GetBucketAcl',
  'GetBucketCORS',
  'GetBucketLocation',
  'GetBucketLogging',
  'GetBucketMetadataTableConfiguration',
  'GetBucketNotification',
  'GetBucketObjectLockConfiguration',
  'GetBucketOwnershipControls',
  'GetBucketPolicy',
  'GetBucketPolicyStatus',
  'GetBucketPublicAccessBlock',
  'GetBucketRequestPayment',
  'GetBucketTagging',
  'GetBucketVersioning',
  'GetBucketWebsite',
  'GetEncryptionConfiguration',
  'GetIntelligentTieringConfiguration',
  'GetInventoryConfiguration',
  'GetLifecycleConfiguration',
  'GetMetricsConfiguration',
  'GetReplicationConfiguration',
  'ListBucket',
  'ListBucketMultipartUploads',
  'ListBucketVersions',
  'PutAccelerateConfiguration',
  'PutAnalyticsConfiguration',
  'PutBucketAcl',
  'PutBucketCORS',
  'PutBucketLogging',
  'PutBucketNotification',
  'PutBucketObjectLockConfiguration',
  'PutBucketOwnershipControls',
  'PutBucketPolicy',
  'PutBucketPublicAccessBlock',
  'PutBucketRequestPayment',
  'PutBucketTagging',
  'PutBucketVersioning',
  'PutBucketWebsite',
  'PutEncryptionConfiguration',
  'PutIntelligentTieringConfiguration',
  'PutInventoryConfiguration',
  'PutLifecycleConfiguration',
  'PutMetricsConfiguration',
  'PutReplicationConfiguration',
];

/** Account-level, access point, job, Storage Lens, grants and multi-region actions. */
const OTHER_ACTIONS = [
  'CreateAccessGrant',
  'CreateAccessGrantsInstance',
  'CreateAccessGrantsLocation',
  'CreateAccessPoint',
  'CreateAccessPointForObjectLambda',
  'CreateJob',
  'CreateMultiRegionAccessPoint',
  'CreateStorageLensGroup',
  'DeleteAccessGrant',
  'DeleteAccessGrantsInstance',
  'DeleteAccessGrantsLocation',
  'DeleteAccessPoint',
  'DeleteAccessPointForObjectLambda',
  'DeleteAccessPointPolicy',
  'DeleteAccessPointPolicyForObjectLambda',
  'DeleteJobTagging',
  'DeleteMultiRegionAccessPoint',
  'DeleteStorageLensConfiguration',
  'DeleteStorageLensConfigurationTagging',
  'DeleteStorageLensGroup',
  'DescribeJob',
  'DescribeMultiRegionAccessPointOperation',
  'GetAccessGrant',
  'GetAccessGrantsInstance',
  'GetAccessGrantsLocation',
  'GetAccessPoint',
  'GetAccessPointConfigurationForObjectLambda',
  'GetAccessPointForObjectLambda',
  'GetAccessPointPolicy',
  'GetAccessPointPolicyForObjectLambda',
  'GetAccessPointPolicyStatus',
  'GetAccessPointPolicyStatusForObjectLambda',
  'GetAccountPublicAccessBlock',
  'GetDataAccess',
  'GetJobTagging',
  'GetMultiRegionAccessPoint',
  'GetMultiRegionAccessPointPolicy',
  'GetMultiRegionAccessPointPolicyStatus',
  'GetMultiRegionAccessPointRoutes',
  'GetStorageLensConfiguration',
  'GetStorageLensConfigurationTagging',
  'GetStorageLensDashboard',
  'GetStorageLensGroup',
  'ListAccessGrants',
  'ListAccessGrantsInstances',
  'ListAccessGrantsLocations',
  'ListAccessPoints',
  'ListAccessPointsForObjectLambda',
  'ListAllMyBuckets',
  'ListCallerAccessGrants',
  'ListJobs',
  'ListMultiRegionAccessPoints',
  'ListStorageLensConfigurations',
  'ListStorageLensGroups',
  'ListTagsForResource',
  'PutAccessPointConfigurationForObjectLambda',
  'PutAccessPointPolicy',
  'PutAccessPointPolicyForObjectLambda',
  'PutAccessPointPublicAccessBlock',
  'PutAccountPublicAccessBlock',
  'PutJobTagging',
  'PutMultiRegionAccessPointPolicy',
  'PutStorageLensConfiguration',
  'PutStorageLensConfigurationTagging',
  'SubmitMultiRegionAccessPointRoutes',
  'TagResource',
  'UntagResource',
  'UpdateAccessGrantsLocation',
  'UpdateJobPriority',
  'UpdateJobStatus',
  'UpdateStorageLensGroup',
];

/** S3-namespace actions that only exist in MinIO. */
const MINIO_S3_ACTIONS: Record<string, ResourceLevel> = {
  ForceDeleteBucket: 'bucket',
  ListenBucketNotification: 'bucket',
  ListenNotification: 'other',
  PutObjectFanOut: 'object',
  ResetBucketReplicationState: 'bucket',
};

export interface ActionInfo {
  /** Canonical spelling, e.g. `s3:GetObject`. */
  name: string;
  level: ResourceLevel;
  minioOnly: boolean;
}

const catalogue = new Map<string, ActionInfo>();
function add(names: string[], level: ResourceLevel, minioOnly = false): void {
  for (const n of names) {
    catalogue.set(`s3:${n}`.toLowerCase(), { name: `s3:${n}`, level, minioOnly });
  }
}
add(OBJECT_ACTIONS, 'object');
add(BUCKET_ACTIONS, 'bucket');
add(OTHER_ACTIONS, 'other');
for (const [n, level] of Object.entries(MINIO_S3_ACTIONS)) add([n], level, true);

export const ALL_S3_ACTIONS: readonly ActionInfo[] = [...catalogue.values()];

/** Looks up an exact (non-wildcard) action, case-insensitively as IAM does. */
export function lookupAction(action: string): ActionInfo | undefined {
  return catalogue.get(action.toLowerCase());
}

/** Converts an IAM wildcard pattern (`*`, `?`) to a case-insensitive regex. */
export function wildcardRegex(pattern: string): RegExp {
  const body = pattern
    .split('')
    .map((c) => (c === '*' ? '.*' : c === '?' ? '.' : c.replace(/[.+^${}()|[\]\\]/g, '\\$&')))
    .join('');
  return new RegExp(`^${body}$`, 'i');
}

/** Expands an action pattern (possibly with wildcards) against the catalogue. */
export function expandAction(pattern: string, extra: readonly string[] = []): ActionInfo[] {
  if (!/[*?]/.test(pattern)) {
    const hit = lookupAction(pattern);
    return hit ? [hit] : [];
  }
  const re = wildcardRegex(pattern);
  const out = ALL_S3_ACTIONS.filter((a) => re.test(a.name));
  for (const e of extra) {
    if (re.test(e)) out.push({ name: e, level: 'other', minioOnly: false });
  }
  return out;
}

export type AccessCategory = 'write' | 'list' | 'read';

/**
 * Classifies an action for the public-access rule. Anything that changes data,
 * permissions or configuration counts as write.
 */
export function accessCategory(action: string): AccessCategory {
  const name = action.replace(/^s3:/i, '');
  if (/^List/i.test(name)) return 'list';
  if (/^Get/i.test(name)) return 'read';
  return 'write';
}
