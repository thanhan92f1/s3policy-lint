# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- Offline linting of S3 bucket policies and IAM identity policies (JSON, including
  the `{"Policy": "..."}` output of `aws s3api get-bucket-policy`): grammar
  validation, public access with severity by action, `s3:*` wildcards,
  `NotPrincipal`/`NotAction`/`NotResource` with `Allow`, missing TLS-only deny,
  bucket-level vs object-level ARN mismatches, invalid resources, unknown or
  MinIO-only actions, unknown condition operators and keys with suggestions,
  overly broad or invalid CIDR ranges, conflicting and duplicate statements.
- Lifecycle configuration checks (JSON and S3 API XML): grammar, missing
  `AbortIncompleteMultipartUpload`, expiration on versioned buckets without
  `NoncurrentVersionExpiration`, overlapping filters, invalid day counts, and
  storage classes unsupported by the selected target (`aws`, `minio`, `ceph`,
  `r2`, `wasabi`).
- CORS configuration checks (JSON, R2-style arrays and S3 API XML): grammar,
  wildcard origins with write methods, wildcard headers with many methods,
  plain-HTTP origins.
- Text, JSON and SARIF 2.1.0 output; exit status by worst severity with
  `--fail-on`; per-rule severity overrides.
- Sidecar config file `.s3policy-lint.json` with target, severity overrides,
  extra actions / condition keys, CIDR thresholds and ignore entries matched by
  rule, file glob, `Sid` and JSON pointer.
- Library API (`lintText`, formatters, config helpers) with TypeScript types.
- Release artefacts: npm package tarball, single-file `s3policy-lint.mjs`
  bundle and `SHA256SUMS`.

[0.1.0]: https://github.com/thanhan92f1/s3policy-lint/releases/tag/v0.1.0
