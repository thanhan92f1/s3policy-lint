import { describe, expect, it } from 'vitest';
import { lintText } from '../src/lint.js';
import { ids, lintFixture, lintObject } from './helpers.js';

const B = 'arn:aws:s3:::example-bucket';
const TLS = {
  Sid: 'DenyInsecureTransport',
  Effect: 'Deny',
  Principal: '*',
  Action: 's3:*',
  Resource: [B, `${B}/*`],
  Condition: { Bool: { 'aws:SecureTransport': 'false' } },
};

function bucketPolicy(...statements: object[]): object {
  return { Version: '2012-10-17', Statement: [TLS, ...statements] };
}

function find(result: ReturnType<typeof lintObject>, ruleId: string) {
  return result.findings.filter((f) => f.ruleId === ruleId);
}

describe('public access severity', () => {
  it('is an error for anonymous writes', () => {
    const [f] = find(lintFixture('rules/S3P003/bad-public-write.json'), 'S3P003');
    expect(f?.severity).toBe('error');
    expect(f?.message).toContain('public (anonymous) write access: s3:PutObject');
    expect(f?.sid).toBe('PublicUpload');
  });

  it('is a warning for anonymous reads and lists', () => {
    expect(
      find(lintFixture('rules/S3P003/bad-public-read-aws-star.json'), 'S3P003')[0]?.severity,
    ).toBe('warning');
    const [list] = find(lintFixture('rules/S3P003/bad-public-list.json'), 'S3P003');
    expect(list?.severity).toBe('warning');
    expect(list?.message).toContain('list access');
  });

  it('treats wildcards by the worst action they expand to', () => {
    const read = lintObject(
      bucketPolicy({ Effect: 'Allow', Principal: '*', Action: 's3:Get*', Resource: `${B}/*` }),
    );
    expect(find(read, 'S3P003')[0]?.severity).toBe('warning');
    const write = lintObject(
      bucketPolicy({ Effect: 'Allow', Principal: '*', Action: 's3:Put*', Resource: `${B}/*` }),
    );
    expect(find(write, 'S3P003')[0]?.severity).toBe('error');
    const all = lintObject(
      bucketPolicy({ Effect: 'Allow', Principal: '*', Action: '*', Resource: `${B}/*` }),
    );
    expect(find(all, 'S3P003')[0]?.severity).toBe('error');
  });

  it('does not count negated or IfExists conditions as restricting', () => {
    for (const Condition of [
      { StringNotEquals: { 'aws:PrincipalOrgID': 'o-exampleorgid' } },
      { StringEqualsIfExists: { 'aws:PrincipalOrgID': 'o-exampleorgid' } },
      { StringLike: { 'aws:PrincipalOrgID': '*' } },
      { IpAddress: { 'aws:SourceIp': ['192.0.2.0/24', '::/0'] } },
    ]) {
      const r = lintObject(
        bucketPolicy({
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: `${B}/*`,
          Condition,
        }),
      );
      expect(ids(r), JSON.stringify(Condition)).toContain('S3P003');
    }
  });

  it('ignores non-public principals', () => {
    const r = lintObject(
      bucketPolicy({
        Effect: 'Allow',
        Principal: { Service: 'logging.s3.amazonaws.com' },
        Action: 's3:PutObject',
        Resource: `${B}/logs/*`,
      }),
    );
    expect(ids(r)).not.toContain('S3P003');
  });
});

describe('locations', () => {
  it('points at the offending element', () => {
    const text = JSON.stringify(
      {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: 's3:GetObjects', Resource: `${B}/*` }],
      },
      null,
      2,
    );
    const r = lintText(text, {}, 'p.json');
    const [f] = find(r, 'S3P010');
    expect(f).toMatchObject({
      line: 6,
      column: 7,
      pointer: '/Statement/0/Action',
      path: '/Statement/0/Action',
    });
    expect(f?.message).toBe('Unknown S3 action "s3:GetObjects" (did you mean "s3:GetObject"?)');
  });

  it('maps findings inside a get-bucket-policy wrapper to the Policy string', () => {
    const inner = JSON.stringify({
      Version: '2012-10-17',
      Statement: [{ Effect: 'allow', Principal: '*' }],
    });
    const text = `{\n  "Policy": ${JSON.stringify(inner)}\n}\n`;
    const r = lintText(text);
    expect(r.kind).toBe('policy');
    expect(r.findings.length).toBeGreaterThan(0);
    for (const f of r.findings) expect([f.line, f.column]).toEqual([2, 3]);
  });

  it('sorts findings by position', () => {
    const r = lintFixture('rules/S3P001/bad-unknown-element.json');
    const lines = r.findings.map((f) => f.line);
    expect(lines).toEqual([...lines].sort((a, b) => a - b));
  });
});

describe('policy grammar details', () => {
  it('suggests element names', () => {
    const r = lintObject({ Version: '2012-10-17', Statment: [] });
    expect(r.findings.map((f) => f.message)).toContain(
      'Unknown top-level element "Statment" (did you mean "Statement"?)',
    );
  });

  it('reports empty arrays and non-string entries', () => {
    const r = lintObject({
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: [], Resource: [B, 3] }],
    });
    const messages = find(r, 'S3P001').map((f) => f.message);
    expect(messages).toContain('Action must not be an empty array');
    expect(messages).toContain('Resource entries must be strings');
  });

  it('rejects invalid principal types', () => {
    const r = lintObject(
      bucketPolicy({
        Effect: 'Allow',
        Principal: { Aws: '111122223333' },
        Action: 's3:GetObject',
        Resource: `${B}/*`,
      }),
    );
    expect(find(r, 'S3P001')[0]?.message).toContain(
      'Unknown principal type "Aws" (did you mean "AWS"?)',
    );
  });

  it('requires an object policy and statement objects', () => {
    expect(ids(lintText('[]', { kind: 'policy' }))).toEqual(['S3P001']);
    const r = lintObject({ Version: '2012-10-17', Statement: ['x'] });
    expect(find(r, 'S3P001')[0]?.message).toBe('Each statement must be an object');
    const r2 = lintObject({ Version: '2012-10-17', Statement: 'x' });
    expect(find(r2, 'S3P001')[0]?.message).toBe(
      'Statement must be an object or an array of objects',
    );
  });

  it('honours an explicit bucket policy type', () => {
    const r = lintObject(
      {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: `${B}/*` }],
      },
      { policyType: 'bucket' },
    );
    expect(ids(r)).toEqual(expect.arrayContaining(['S3P001', 'S3P007']));
  });
});

describe('actions', () => {
  it('reports MinIO-only S3 actions as notes outside MinIO', () => {
    const [f] = find(lintFixture('rules/S3P010/bad-minio-only.json'), 'S3P010');
    expect(f?.severity).toBe('note');
    expect(
      find(lintFixture('rules/S3P010/bad-minio-only.json', { target: 'minio' }), 'S3P010'),
    ).toEqual([]);
  });

  it('accepts extra actions from the config', () => {
    const policy = {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Action: 's3:BrandNewAction', Resource: '*' }],
    };
    expect(ids(lintObject(policy))).toContain('S3P010');
    expect(ids(lintObject(policy, { extraActions: ['s3:BrandNewAction'] }))).not.toContain(
      'S3P010',
    );
  });

  it('notes partial wildcards with the number of matching actions', () => {
    const [f] = find(lintFixture('rules/S3P004/bad-partial.json'), 'S3P004');
    expect(f?.severity).toBe('note');
    expect(f?.message).toMatch(/"s3:Get\*" \(\d+ known actions\)/);
  });
});

describe('resource level mismatch', () => {
  it('suggests the bucket ARN for bucket-level actions', () => {
    const [f] = find(lintFixture('rules/S3P008/bad-listbucket-on-objects.json'), 'S3P008');
    expect(f?.message).toContain('add "arn:aws:s3:::example-bucket" to Resource');
  });

  it('suggests an object ARN for object-level actions', () => {
    const [f] = find(lintFixture('rules/S3P008/bad-getobject-on-bucket.json'), 'S3P008');
    expect(f?.message).toContain('s3:GetObject, s3:PutObject apply to objects');
    expect(f?.message).toContain('add "arn:aws:s3:::example-bucket/*" to Resource');
  });
});

describe('conditions and CIDRs', () => {
  it('suggests the right condition key', () => {
    const [f] = find(lintFixture('rules/S3P012/bad-key-typo.json'), 'S3P012');
    expect(f?.message).toBe(
      'Unknown condition key "aws:SecureTransprot" (did you mean "aws:SecureTransport"?)',
    );
  });

  it('suggests a prefix for bare keys', () => {
    const [f] = find(lintFixture('rules/S3P012/bad-no-prefix.json'), 'S3P012');
    expect(f?.message).toContain('did you mean "aws:SourceIp"?');
  });

  it('accepts extra condition keys', () => {
    const policy = {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:FutureKey': 'x' } },
        },
      ],
    };
    expect(ids(lintObject(policy))).toContain('S3P012');
    expect(ids(lintObject(policy, { extraConditionKeys: ['aws:FutureKey'] }))).not.toContain(
      'S3P012',
    );
  });

  it('reports invalid addresses as errors and broad ones as warnings', () => {
    expect(find(lintFixture('rules/S3P013/bad-invalid.json'), 'S3P013')[0]?.severity).toBe('error');
    const [broad] = find(lintFixture('rules/S3P013/bad-any-ipv4.json'), 'S3P013');
    expect(broad?.severity).toBe('warning');
    expect(broad?.message).toContain('4,294,967,296 addresses');
  });

  it('uses configurable prefix thresholds', () => {
    const policy = {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: { IpAddress: { 'aws:SourceIp': '192.0.2.0/24' } },
        },
      ],
    };
    expect(ids(lintObject(policy))).not.toContain('S3P013');
    expect(ids(lintObject(policy, { broadCidr: { ipv4: 28 } }))).toContain('S3P013');
  });
});

describe('conflicts', () => {
  it('names the overlapping actions', () => {
    const [f] = find(lintFixture('rules/S3P014/bad-allow-deny.json'), 'S3P014');
    expect(f?.severity).toBe('warning');
    expect(f?.message).toContain(
      'Statement "Read" allows s3:PutObject, but Statement "NoWrite" denies',
    );
  });

  it('reports exact duplicates as notes', () => {
    const [f] = find(lintFixture('rules/S3P014/bad-duplicate.json'), 'S3P014');
    expect(f?.severity).toBe('note');
  });
});

describe('severity overrides', () => {
  it('can turn rules off or change their level by id or name', () => {
    const base = lintFixture('rules/S3P007/bad-no-tls.json');
    expect(find(base, 'S3P007')[0]?.severity).toBe('warning');
    expect(
      find(lintFixture('rules/S3P007/bad-no-tls.json', { rules: { S3P007: 'off' } }), 'S3P007'),
    ).toEqual([]);
    const err = lintFixture('rules/S3P007/bad-no-tls.json', {
      rules: { 'missing-tls-deny': 'error' },
    });
    expect(find(err, 'S3P007')[0]?.severity).toBe('error');
  });

  it('rejects unknown rules in overrides', () => {
    expect(() => lintText('{}', { rules: { NOPE: 'off' } })).toThrow('unknown rule "NOPE"');
  });
});
