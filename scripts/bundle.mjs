// Builds out/s3policy-lint.mjs: the CLI and its runtime dependencies in one
// file that runs on Node.js 20+ without npm install. Licence texts of bundled
// third-party packages are appended as a comment.
import { build } from 'esbuild';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const result = await build({
  entryPoints: ['src/bin.ts'],
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'esm',
  write: false,
  metafile: true,
  legalComments: 'none',
  outfile: 'out/s3policy-lint.mjs',
});

const packages = new Set();
for (const input of Object.keys(result.metafile.inputs)) {
  const m = /node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input);
  if (m) packages.add(m[1]);
}

const licences = [];
for (const name of [...packages].sort()) {
  const dir = join('node_modules', name);
  const meta = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  const file = ['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'license'].find((f) =>
    existsSync(join(dir, f)),
  );
  const text = file ? readFileSync(join(dir, file), 'utf8').trim() : `License: ${meta.license}`;
  licences.push(`${name}@${meta.version}\n\n${text}`);
}

let code = result.outputFiles[0].text.replace(/^#!.*\n/, '');
const header = [
  '#!/usr/bin/env node',
  `// ${pkg.name} ${pkg.version} - ${pkg.homepage}`,
  `// MIT License. Bundled third-party packages: ${[...packages].sort().join(', ') || 'none'} (licences at the end of this file).`,
  '',
].join('\n');
const footer = `\n/*\nThird-party licences\n\n${licences.join('\n\n---\n\n').replace(/\*\//g, '* /')}\n*/\n`;
code = header + code + footer;

const out = 'out/s3policy-lint.mjs';
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, code, { mode: 0o755 });
console.log(
  `wrote ${out} (${(code.length / 1024).toFixed(1)} KiB, bundles: ${[...packages].join(', ')})`,
);
