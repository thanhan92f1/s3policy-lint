# s3policy-lint

[![CI](https://github.com/thanhan92f1/s3policy-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/s3policy-lint/actions/workflows/ci.yml)

An offline linter for **S3 bucket policies, IAM-style user policies and bucket
lifecycle / CORS configurations**, for AWS S3 and S3-compatible storage
(MinIO, Ceph RGW, Cloudflare R2, Wasabi).

It reads the JSON you keep in your repository (or the JSON / XML the S3 API
returns), and reports mistakes before they reach a bucket: public write access,
`s3:ListBucket` on `bucket/*`, a missing TLS-only deny, `aws:SecureTransprot`,
a lifecycle without `AbortIncompleteMultipartUpload`, `AllowedOrigin: "*"` with
`DELETE`, and so on. Output is plain text, JSON or SARIF 2.1.0 (for GitHub code
scanning), and the exit status reflects the worst finding.

Nothing is sent anywhere: no credentials, no network access, no AWS SDK.

## Why

Bucket policies fail quietly. A policy that grants `s3:ListBucket` on
`arn:aws:s3:::bucket/*` is accepted by S3 and simply never matches. A
lifecycle rule that expires objects on a versioned bucket only adds delete
markers, and the old versions are billed forever. A `Principal: "*"` that was
meant for one static-website prefix ends up granting `s3:*`. These are easy to
catch by reading the document, which is what this tool does, in CI and in
pre-commit hooks.

## Install

Requires Node.js 20 or later.

From a release (no npm registry involved):

```sh
# single file, no dependencies to install
curl -LO https://github.com/thanhan92f1/s3policy-lint/releases/download/v0.1.0/s3policy-lint.mjs
curl -LO https://github.com/thanhan92f1/s3policy-lint/releases/download/v0.1.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
node s3policy-lint.mjs --help

# or the npm package tarball, as a CLI and a library
npm install -g https://github.com/thanhan92f1/s3policy-lint/releases/download/v0.1.0/s3policy-lint-0.1.0.tgz
s3policy-lint --help
```

From source:

```sh
git clone https://github.com/thanhan92f1/s3policy-lint.git
cd s3policy-lint
npm install && npm run build
node dist/bin.js --help
```

The package is not published to the npm registry.

## Usage

```sh
s3policy-lint [options] <file|directory|->...
```

Files can be JSON (policies, lifecycle and CORS configurations in the shape
the AWS CLI and SDKs use) or XML (lifecycle and CORS configurations as returned
by the S3 REST API). The document kind is detected from its content. The output
of `aws s3api get-bucket-policy` (`{"Policy": "<escaped JSON>"}`) is unwrapped
automatically. Directories are searched recursively for `*.json` and `*.xml`;
files there that are not S3 documents (for example `package.json`) are skipped.

| Option | Description |
| --- | --- |
| `-f, --format text\|json\|sarif` | Output format (default `text`). |
| `-o, --output <file>` | Write the report to a file. |
| `-t, --target aws\|minio\|ceph\|r2\|wasabi` | Storage backend (default `aws`). Affects storage classes and MinIO-specific actions. |
| `-k, --kind auto\|policy\|lifecycle\|cors` | Force the document kind. |
| `--policy-type auto\|bucket\|identity` | Bucket policy (statements need a `Principal`) or identity policy (no `Principal`). `auto` decides from the document. |
| `--versioned`, `--unversioned` | Tell the lifecycle checks whether the bucket is versioned. Without either flag, versioning is inferred from noncurrent-version actions in the configuration. |
| `--fail-on error\|warning\|note\|none` | Lowest severity that makes the exit status non-zero (default `warning`). |
| `--rule <id>=<level>` | Override a rule: `error`, `warning`, `note` or `off`. Repeatable. |
| `-c, --config <file>` | Config file (default `./.s3policy-lint.json` if it exists). |
| `--no-config` | Ignore the config file. |
| `--list-rules` | Print the rule table. |

### Exit status

| Code | Meaning |
| --- | --- |
| 0 | No unsuppressed finding at or above `--fail-on`. |
| 1 | The worst finding is a note (only with `--fail-on note`). |
| 2 | The worst finding is a warning. |
| 3 | The worst finding is an error (including unparsable files). |
| 64 | Usage error or invalid config file. |
| 66 | An input file or the config file does not exist or cannot be read. |

### Example

`policy.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicRead",
      "Effect": "Allow",
      "Principal": "*",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": "arn:aws:s3:::example-bucket/*"
    }
  ]
}
```

```console
$ s3policy-lint policy.json
policy.json
  3:3     warning No statement denies requests where aws:SecureTransport is false, so plain HTTP access is allowed. Add a Deny for Principal "*" and "s3:*" with Condition {"Bool": {"aws:SecureTransport": "false"}}  [S3P007 missing-tls-deny]
  7:7     warning Statement "PublicRead" grants public (anonymous) list access: s3:ListBucket, s3:GetObject. Restrict the Principal or add a condition such as aws:SourceIp, aws:SourceVpce or aws:PrincipalOrgID  [S3P003 public-access]
  9:7     warning s3:ListBucket applies to the bucket itself, but Statement "PublicRead" only lists object ARNs; add "arn:aws:s3:::example-bucket" to Resource  [S3P008 resource-level-mismatch]

3 problems (0 errors, 3 warnings, 0 notes) in 1 file
$ echo $?
2
```

A lifecycle configuration fetched from a MinIO server through the S3 API:

```sh
aws s3api get-bucket-lifecycle-configuration --bucket example-bucket \
  --endpoint-url https://minio.example.com > lifecycle.json
s3policy-lint --target minio lifecycle.json
```

In GitHub Actions, upload SARIF so findings show up as code-scanning alerts:

```yaml
- run: node s3policy-lint.mjs --format sarif --output s3policy.sarif --fail-on none infra/s3
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: s3policy.sarif
```

## Rules

Each rule has an ID and a name; either can be used in `--rule` and in the
config file. Some rules pick a lower severity for particular findings (shown in
the description).

| ID | Name | Applies to | Level | What it catches |
| --- | --- | --- | --- | --- |
| S3X001 | parse-error | all | error | File is not valid JSON or XML. |
| S3X002 | unknown-document | all | error | Not recognisable as a policy, lifecycle or CORS document (use `--kind`). |
| S3X003 | duplicate-key | all | warning | A JSON object repeats a key; most parsers keep only the last value, e.g. a second `Condition`. |
| S3P001 | policy-grammar | policy | error | Unknown elements, wrong types, `Effect` not `Allow`/`Deny`, missing `Action`/`Resource`, `Action` + `NotAction` together, malformed `Principal`, duplicate `Sid`, missing `Principal` in a bucket policy. |
| S3P002 | policy-version | policy | warning | `Version` missing or `2008-10-17` (policy variables such as `${aws:username}` do not work). |
| S3P003 | public-access | policy | error / warning | `Allow` for `Principal: "*"` or `{"AWS": "*"}` without a restricting condition (`aws:SourceIp`, `aws:SourceVpce`, `aws:PrincipalOrgID`, ...). Error for write, delete and permission actions, warning for read and list. `aws:Referer` does not count as a restriction. |
| S3P004 | wildcard-action | policy | warning / note | `Allow` with `s3:*`, `*` or `admin:*` (warning), or partial wildcards such as `s3:Put*` (note). |
| S3P005 | allow-not-principal | policy | error | `Allow` with `NotPrincipal`: everyone except the listed principals, anonymous users included. |
| S3P006 | allow-not-action | policy | warning | `Allow` with `NotAction` or `NotResource`. |
| S3P007 | missing-tls-deny | policy | warning | Bucket policy has no `Deny` on `aws:SecureTransport = false` (or `s3:TlsVersion`). |
| S3P008 | resource-level-mismatch | policy | warning | Bucket-level actions (`s3:ListBucket`, `s3:GetBucketPolicy`, ...) only on object ARNs (`bucket/*`), or object-level actions (`s3:GetObject`, ...) only on bucket ARNs. |
| S3P009 | invalid-resource | policy | error / warning | `s3://` URLs or bare bucket names instead of ARNs, invalid partitions, non-S3 ARNs in a bucket policy, invalid bucket names (warning), several buckets in one bucket policy (warning). |
| S3P010 | unknown-action | policy | warning / note | Misspelled or unknown `s3:` actions (with a suggestion), wildcards that match nothing, MinIO `admin:` actions outside `--target minio`, MinIO-only `s3:` actions elsewhere (note). |
| S3P011 | unknown-condition-operator | policy | error | Operators that do not exist, e.g. `StringEqual` or `NullIfExists`. `ForAnyValue:`/`ForAllValues:` and `...IfExists` are understood. |
| S3P012 | unknown-condition-key | policy | warning | Misspelled `aws:`/`s3:` keys (keys are compared case-insensitively, like IAM does), keys without a service prefix, keys compared with an operator of the wrong type (`StringEquals` on `aws:SourceIp`), `Bool` values other than `true`/`false`. |
| S3P013 | broad-cidr | policy | warning / error | `aws:SourceIp` ranges shorter than /8 (IPv4) or /32 (IPv6) in an `Allow`, or in a `Deny` with `NotIpAddress`; invalid addresses (error). Thresholds are configurable. |
| S3P014 | conflicting-statements | policy | warning / note | An `Allow` and a `Deny` for the same principal, resources and conditions sharing actions (the `Allow` is dead), or duplicated statements (note). |
| S3L001 | lifecycle-grammar | lifecycle | error | Missing or invalid `Status`, missing `Filter`, `Filter` and legacy `Prefix` together, several predicates without `And`, rules without actions, invalid `Expiration`, dates that are not midnight UTC, tag filters with `AbortIncompleteMultipartUpload` or `ExpiredObjectDeleteMarker`, duplicate IDs. |
| S3L002 | missing-abort-multipart | lifecycle | warning | No enabled rule cleans up incomplete multipart uploads, which are billed until deleted. |
| S3L003 | missing-noncurrent-expiration | lifecycle | warning | Expiration on a versioned bucket without a `NoncurrentVersionExpiration` covering the same objects. |
| S3L004 | overlapping-filters | lifecycle | warning | Two enabled rules match the same objects (prefix, tags and size ranges are compared) and define the same kind of action. |
| S3L005 | invalid-days | lifecycle | error / warning | `Days`, `NoncurrentDays` or `DaysAfterInitiation` of 0, negative or fractional; IA transitions before 30 days; expiration not after the last transition; `Days: 0` transitions to Glacier classes (warning). |
| S3L006 | unsupported-storage-class | lifecycle | error / warning | Storage classes the target does not have: unknown classes on AWS, anything but `STANDARD_IA` on R2, any transition on Wasabi, AWS class names on MinIO (tiers are named) and Ceph (placement-defined) as warnings, noncurrent actions on R2 (no versioning). |
| S3C001 | cors-grammar | cors | error | Missing `AllowedMethods`/`AllowedOrigins`, methods other than `GET PUT POST DELETE HEAD` (case-sensitive), more than one `*` in an origin or header, wildcards in `ExposeHeaders`, invalid `MaxAgeSeconds`, more than 100 rules, duplicate IDs. |
| S3C002 | wildcard-origin-write | cors | error / warning | `AllowedOrigin: "*"` (or `https://*`) with `DELETE` (error) or `PUT`/`POST` (warning). |
| S3C003 | wildcard-headers-many-methods | cors | warning | `AllowedHeader: "*"` with three or more methods including a write method. |
| S3C004 | insecure-origin | cors | note | Plain `http://` origins other than localhost. |

## Configuration file

Put `.s3policy-lint.json` in the directory you run the linter from, or pass
`--config`. Command-line flags take precedence.

```json
{
  "target": "minio",
  "failOn": "warning",
  "versioning": true,
  "rules": {
    "missing-tls-deny": "off",
    "S3L004": "note"
  },
  "extraActions": ["s3:SomeBrandNewAction"],
  "extraConditionKeys": ["aws:SomeNewKey"],
  "broadCidr": { "ipv4": 16, "ipv6": 48 },
  "ignore": [
    {
      "rule": "public-access",
      "files": ["buckets/website/*.json"],
      "sid": "PublicReadForWebsite",
      "reason": "static website, reviewed in #123"
    },
    { "rule": "S3L002", "files": ["**/archive-*.xml"], "reason": "no multipart uploads" }
  ]
}
```

`ignore` entries are the inline-suppression mechanism: S3 documents are plain
JSON and cannot carry comments, so suppressions live in this sidecar file
instead. An entry needs `rule` (ID, name or `*`) and may narrow the match with
`files` (globs relative to the config file; `*`, `**` and `?` are supported),
`sid` (statement `Sid`, or lifecycle / CORS rule `ID`) and `pointer` (a JSON
pointer such as `/Statement/2`; findings at or below it match). Suppressed
findings do not affect the exit status; they are counted in the text output,
marked `"suppressed"` in JSON output and emitted with an external suppression
in SARIF.

## Library

```ts
import { lintText, formatSarif } from 's3policy-lint';

const result = lintText(policyJson, { target: 'aws' }, 'policy.json');
for (const f of result.findings) {
  console.log(`${f.line}:${f.column} ${f.severity} ${f.ruleId} ${f.message}`);
}
console.log(formatSarif([result]));
```

`lintText(text, options?, fileName?)` never throws on malformed input; syntax
errors are returned as `S3X001` findings. Each finding carries `ruleId`,
`ruleName`, `severity`, `message`, `line`, `column` (1-based, UTF-16 code
units), a JSON `pointer` into the document, a display `path` (an XML element
path for XML input) and the statement `sid` / rule ID when known. Also exported:
`RULES`, `parseConfig`, `optionsFromConfig`, `applyIgnores`, `formatText`,
`formatJson`, `buildSarif`, `runCli`.

## Limitations

1. **Not an IAM policy simulator.** The linter reads documents one at a time
   and applies rules. It does not evaluate requests, combine bucket and
   identity policies, or follow role assumption.
2. It does **not** see account-level settings: S3 Block Public Access,
   Service Control Policies, Resource Control Policies, permission boundaries,
   bucket ACLs, Object Ownership, access point policies, KMS key policies or
   VPC endpoint policies. A finding such as `public-access` can therefore be
   harmless if Block Public Access is on, and a clean result does not mean the
   bucket is private.
3. The action and condition-key catalogues are compiled by hand from public
   AWS documentation and will lag behind new releases. Use `extraActions` and
   `extraConditionKeys` for anything newer.
4. Backend support differs in details that are not modelled: Ceph RGW and
   MinIO implement subsets of the policy language; Cloudflare R2 does not
   support bucket policies at all. Storage-class checks for MinIO and Ceph are
   warnings because valid names depend on server configuration.
5. Versioning state is not part of a lifecycle document. Pass `--versioned` /
   `--unversioned` (or `versioning` in the config) when the inference is wrong.
6. Line and column numbers for XML input are located by element search and may
   point at the parent element in unusual documents.

## Related

[s3presign](https://github.com/thanhan92f1/s3presign) is a sibling project by
the same author: offline presigned URLs for S3 and S3-compatible storage,
written in Rust. It shares no code with
this linter.

## Licence

MIT, see [LICENSE](LICENSE). The single-file release bundles
[fast-xml-parser](https://github.com/NaturalIntelligence/fast-xml-parser)
(MIT) and its small runtime dependencies; their licence texts are appended to
the bundle.
