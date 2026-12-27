import { describe, expect, it } from 'vitest';
import { ids, lintFixture, lintObject } from './helpers.js';

const ABORT = { AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 } };

describe('lifecycle rules', () => {
  it('locates findings in XML documents', () => {
    const r = lintFixture('rules/S3L005/bad-zero.xml');
    expect(r.kind).toBe('lifecycle');
    const f = r.findings.find((x) => x.ruleId === 'S3L005');
    expect(f).toMatchObject({
      line: 6,
      column: 17,
      sid: 'expire-now',
      path: '/LifecycleConfiguration/Rule[1]/Expiration/Days',
      message: 'Expiration Days is 0; it must be at least 1',
    });
  });

  it('only infers versioning when the config mentions noncurrent versions', () => {
    const doc = {
      Rules: [{ ID: 'e', Status: 'Enabled', Filter: {}, Expiration: { Days: 30 }, ...ABORT }],
    };
    expect(ids(lintObject(doc))).not.toContain('S3L003');
    expect(ids(lintObject(doc, { versioning: true }))).toContain('S3L003');
    const withMarker = {
      Rules: [
        ...doc.Rules,
        {
          ID: 'm',
          Status: 'Enabled',
          Filter: { Prefix: 'x/' },
          Expiration: { ExpiredObjectDeleteMarker: true },
        },
      ],
    };
    expect(ids(lintObject(withMarker))).toContain('S3L003');
    expect(ids(lintObject(withMarker, { versioning: false }))).not.toContain('S3L003');
  });

  it('distinguishes zero-day transitions by storage class', () => {
    const glacier = lintFixture('rules/S3L005/bad-glacier-zero.json').findings.find(
      (f) => f.ruleId === 'S3L005',
    );
    expect(glacier?.severity).toBe('warning');
    const r = lintObject(
      {
        Rules: [
          {
            ID: 'x',
            Status: 'Enabled',
            Filter: {},
            Transitions: [{ Days: 0, StorageClass: 'WARM' }],
            ...ABORT,
          },
        ],
      },
      { target: 'minio' },
    );
    expect(r.findings.find((f) => f.ruleId === 'S3L005')?.severity).toBe('error');
  });

  it('reports storage class problems with target-specific severity', () => {
    const minio = lintFixture('rules/S3L006/bad-glacier.target-minio.json').findings;
    expect(minio.find((f) => f.ruleId === 'S3L006')?.severity).toBe('warning');
    const r2 = lintFixture('rules/S3L006/bad-glacier.target-r2.json').findings;
    expect(r2.find((f) => f.ruleId === 'S3L006')?.severity).toBe('error');
    const aws = lintFixture('rules/S3L006/bad-unknown-class.json').findings;
    expect(aws.find((f) => f.ruleId === 'S3L006')?.message).toContain('did you mean "GLACIER"?');
  });

  it('explains overlapping rules', () => {
    const [f] = lintFixture('rules/S3L004/bad-overlap.json').findings.filter(
      (x) => x.ruleId === 'S3L004',
    );
    expect(f?.message).toContain('Rule "logs" (prefix "logs/") overlaps Rule "all" (prefix "")');
    expect(f?.message).toContain('both define Expiration');
  });

  it('checks structure of nested elements', () => {
    const r = lintObject({
      Rules: [
        {
          ID: 'x',
          Status: 'Enabled',
          Filter: {
            And: {
              Prefix: 1,
              Tags: [{ Key: 'a' }, { Key: 'b', Value: 'c' }, { Key: 'b', Value: 'd' }],
            },
          },
          Transitions: [{ Days: 30 }, 'bad'],
          NoncurrentVersionTransitions: [{ StorageClass: 'GLACIER' }],
          NoncurrentVersionExpiration: { NewerNoncurrentVersions: 2 },
          AbortIncompleteMultipartUpload: {},
          Expiration: { ExpiredObjectDeleteMarker: 'yes' },
        },
      ],
    });
    const messages = r.findings.filter((f) => f.ruleId === 'S3L001').map((f) => f.message);
    expect(messages).toEqual(
      expect.arrayContaining([
        'Prefix must be a string',
        'Tag must be an object with string Key and Value',
        'Tag key "b" appears twice in the same filter',
        'Transition has no StorageClass',
        'Transitions entries must be objects',
        'NoncurrentVersionTransition needs NoncurrentDays',
        'NoncurrentVersionExpiration needs NoncurrentDays',
        'AbortIncompleteMultipartUpload needs DaysAfterInitiation',
        'ExpiredObjectDeleteMarker must be true or false',
        'ExpiredObjectDeleteMarker cannot be used in a rule with a tag filter',
      ]),
    );
  });

  it('rejects non-object documents and rules', () => {
    expect(ids(lintObject({ Rules: ['x'] }))).toContain('S3L001');
    expect(ids(lintObject({ Rules: 'x' }))).toContain('S3L001');
    expect(ids(lintObject([1], { kind: 'lifecycle' }))).toEqual(['S3L001']);
  });
});
