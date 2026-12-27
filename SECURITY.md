# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/s3policy-lint/security/advisories/new)
rather than in a public issue. Include the input that triggers the problem and
the version you used. You should get a first response within a week.

Relevant issues include crashes or excessive resource use on crafted input
(the linter parses untrusted JSON and XML), and false negatives where a rule
that claims to detect a dangerous configuration misses it.

## Scope

s3policy-lint only reads files and never contacts S3 or any other service. A
clean report is not a guarantee that a bucket is private: see the Limitations
section of the README for what the tool cannot see (Block Public Access, SCPs,
ACLs and other account-level controls).
