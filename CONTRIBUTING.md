# Contributing

Thanks for taking the time to improve s3policy-lint.

## Development

```sh
npm install
npm test            # vitest: unit tests and fixture tests
npm run typecheck   # tsc --noEmit
npm run lint        # eslint
npm run format      # prettier --write
npm run build       # compile to dist/
npm run bundle      # single-file out/s3policy-lint.mjs
npm run smoke       # run the built CLI against fixtures
```

Node.js 20 or later is required. CI runs the tests on Ubuntu and Windows with
Node.js 20 and 22, plus type checking, ESLint, Prettier, coverage and gitleaks.

## Adding or changing a rule

1. Add or update the rule metadata in `src/rules.ts` (ID, name, kind, highest
   severity, one-line description).
2. Implement the check in `src/policy/lint.ts`, `src/lifecycle/lint.ts` or
   `src/cors/lint.ts`. Report through `ctx.report(ruleId, pointer, message)` with
   a JSON pointer to the most specific element, so that line numbers are useful.
3. Add fixtures under `test/fixtures/rules/<RULE-ID>/`: files named `bad-*`
   must trigger the rule and files named `good-*` must not. Options can be put
   in the file name, e.g. `bad-glacier.target-r2.json` or
   `bad-expire.versioned.json`. Every rule needs at least one of each.
4. Add focused unit tests for messages and severities when they matter.
5. Update the rule table in `README.md` and the `Unreleased` section of
   `CHANGELOG.md`.

Messages should say what is wrong, why it matters and, where possible, what to
write instead. Avoid rules that cannot be decided from the document alone.

## Updating the action and condition-key catalogues

`src/policy/actions.ts` and `src/policy/conditions.ts` are maintained by hand
from the public AWS service authorisation reference. Please link the relevant
documentation page in the pull request.

## Examples and test data

Use documentation values only: account `111122223333`, buckets such as
`example-bucket`, domains under `example.com`, and IP ranges from RFC 5737
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849
(`2001:db8::/32`).

## Pull requests

Keep pull requests focused, make sure `npm test`, `npm run typecheck`,
`npm run lint` and `npm run format:check` pass, and describe user-visible
changes in the changelog.
