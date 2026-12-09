// Compares the built extension with the package that was uploaded to the browser store.
// checksums/<target>-<version>.sha256 lists the SHA-256 of every file in that package.
// Usage (after npm run build): npm run verify [chrome]
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const target = process.argv[2] ?? 'chrome';
const dir = join(root, 'dist-extension', target);
const { version } = JSON.parse(readFileSync(join(root, 'extension', 'manifest.json'), 'utf8'));
const list = join(root, 'checksums', `${target}-${version}.sha256`);
if (!existsSync(dir)) { console.error(`${relative(root, dir)} does not exist. Run "npm run build" first.`); process.exit(1); }
if (!existsSync(list)) { console.log(`No checksums for ${target} ${version} yet: nothing to compare.`); process.exit(0); }

const sha256 = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
const walk = (d) => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : [join(d, f)]));
const expected = new Map(readFileSync(list, 'utf8').trim().split('\n').map((l) => l.split(/\s+/)).map(([hash, name]) => [name, hash]));
const built = new Map(walk(dir).map((f) => [relative(dir, f).split(sep).join('/'), sha256(f)]));

const problems = [];
for (const [name, hash] of expected) {
  if (!built.has(name)) problems.push(`missing: ${name}`);
  else if (built.get(name) !== hash) problems.push(`different: ${name}`);
}
for (const name of built.keys()) if (!expected.has(name)) problems.push(`extra: ${name}`);

if (problems.length) {
  console.error(`The build differs from the ${target} store package ${version}:\n${problems.map((p) => `  ${p}`).join('\n')}`);
  process.exit(1);
}
console.log(`All ${expected.size} files are identical to the ${target} store package ${version}.`);
