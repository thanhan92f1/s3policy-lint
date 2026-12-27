// Runs the built CLI (dist/bin.js and, if present, out/s3policy-lint.mjs)
// against fixtures and checks exit codes and output formats.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const entries = ['dist/bin.js', 'out/s3policy-lint.mjs'].filter((f) => existsSync(f));
if (!entries.includes('dist/bin.js')) {
  console.error('dist/bin.js is missing; run npm run build first');
  process.exit(1);
}

let failures = 0;
function check(entry, args, expectCode, test, input) {
  const r = spawnSync(process.execPath, [entry, ...args], { encoding: 'utf8', input });
  const ok = r.status === expectCode && (!test || test(r.stdout));
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${entry} ${args.join(' ')} -> ${r.status}`);
  if (!ok) {
    failures++;
    console.log(r.stdout, r.stderr);
  }
}

for (const entry of entries) {
  check(entry, ['--version'], 0, (out) => out.trim() === pkg.version);
  const clean = ['bucket-policy.json', 'lifecycle.json', 'cors.json'].map(
    (f) => `test/fixtures/clean/${f}`,
  );
  check(entry, clean, 0, (out) => out.includes('No problems found in 3 files'));
  check(entry, ['test/fixtures/rules/S3P003/bad-public-write.json'], 3);
  check(entry, ['test/fixtures/rules/S3L005/bad-zero.xml', '--format', 'json'], 3, (out) => {
    const report = JSON.parse(out);
    return report.summary.error === 1;
  });
  check(
    entry,
    ['-', '--format', 'sarif'],
    2,
    (out) => JSON.parse(out).version === '2.1.0',
    readFileSync('test/fixtures/rules/S3C002/bad-put.json', 'utf8'),
  );
  check(entry, ['--target', 'r2', 'test/fixtures/rules/S3L006/bad-glacier.target-r2.json'], 3);
  check(entry, ['--no-such-flag'], 64);
}

if (failures > 0) {
  console.error(`${failures} smoke check(s) failed`);
  process.exit(1);
}
