// Builds the browser extension from /extension into dist-extension/{chrome,firefox,chrome-test} and zips the store
// packages into extension-build/. Usage: npm run build:ext
//   chrome       Chrome Web Store and Microsoft Edge Add-ons package
//   firefox      addons.mozilla.org package (gecko id and data-collection declaration added)
//   chrome-test  only for automated tests: can capture any tab without a click, has a worker to read its id, and is
//                compiled with the test hooks (__TEST_HOOKS__); the store packages are compiled without them
//   source zip   the files addons.mozilla.org reviewers need to rebuild the Firefox package, with instructions
import { build } from 'vite';
import { Resvg } from '@resvg/resvg-js';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const root = fileURLToPath(new URL('..', import.meta.url));
const ext = join(root, 'extension');
const pub = join(ext, 'public');
const dist = join(root, 'dist-extension');
const zips = join(root, 'extension-build');
const manifest = JSON.parse(readFileSync(join(ext, 'manifest.json'), 'utf8'));

// 1. Icons from the site's favicon.svg. Toolbar sizes fill the square; the 128 px icon (install dialog, extensions
//    page) has 96 px of artwork with transparent padding, as the Chrome Web Store asks. The popup shows the SVG itself.
const svg = readFileSync(join(root, 'public', 'favicon.svg'), 'utf8');
mkdirSync(join(pub, 'icons'), { recursive: true });
const padded = svg.replace(/viewBox="([\d.\s-]+)"/, (_, vb) => {
  const [x, y, w, h] = vb.trim().split(/\s+/).map(Number);
  const p = w / 6; // 6 + 1/3 of the width on each side: the artwork is exactly 75 % (96 of 128 px)
  return `viewBox="${x - p} ${y - p} ${w + 2 * p} ${h + 2 * p}"`;
});
for (const size of [16, 32, 48, 128]) {
  const png = new Resvg(size === 128 ? padded : svg, { fitTo: { mode: 'width', value: size } }).render().asPng();
  writeFileSync(join(pub, 'icons', `icon-${size}.png`), png);
}
writeFileSync(join(pub, 'icons', 'logo.svg'), svg);

// 2. Fonts: the site's own Geist files, bundled so the popup makes no network request.
mkdirSync(join(pub, 'fonts'), { recursive: true });
for (const f of ['Geist-Variable.woff2', 'GeistMono-Variable.woff2']) cpSync(join(root, 'public', 'fonts', f), join(pub, 'fonts', f));

// 3. Licences of the third-party code and fonts inside the package (jsQR: Apache-2.0, Geist: SIL OFL 1.1).
const lic = (pkg, file) => readFileSync(join(root, 'node_modules', pkg, file), 'utf8').trim();
const ver = (pkg) => JSON.parse(readFileSync(join(root, 'node_modules', pkg, 'package.json'), 'utf8')).version;
writeFileSync(join(pub, 'THIRD_PARTY_NOTICES.txt'), [
  'OTP Generator browser extension: third-party software',
  '',
  `jsQR ${ver('jsqr')} (QR code decoding), https://github.com/cozmo/jsQR`,
  'Licensed under the Apache License 2.0:',
  '',
  lic('jsqr', 'LICENSE'),
  '',
  '----------------------------------------------------------------------',
  '',
  `Geist and Geist Mono fonts (geist ${ver('geist')}), https://vercel.com/font`,
  'Licensed under the SIL Open Font License 1.1:',
  '',
  lic('geist', 'LICENSE.txt'),
  '',
].join('\n'));

// 4. Popup bundle: once for the stores, once (with the test hooks) for the automated tests.
const bundle = (outDir, testHooks) => build({
  configFile: false,
  root: ext,
  base: './',
  publicDir: pub,
  logLevel: 'warn',
  define: { __TEST_HOOKS__: JSON.stringify(testHooks) },
  worker: { format: 'es' },
  build: {
    outDir,
    emptyOutDir: true,
    target: 'es2022',
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    rollupOptions: { input: { popup: join(ext, 'popup.html'), options: join(ext, 'options.html') } },
  },
});
const chromeDir = join(dist, 'chrome');
const testDir = join(dist, 'chrome-test');
await bundle(chromeDir, false);
await bundle(testDir, true);

// 5. Manifests.
const write = (dir, m) => writeFileSync(join(dir, 'manifest.json'), JSON.stringify(m, null, 2) + '\n');
write(chromeDir, manifest);

const firefoxDir = join(dist, 'firefox');
rmSync(firefoxDir, { recursive: true, force: true });
cpSync(chromeDir, firefoxDir, { recursive: true });
const { minimum_chrome_version: _drop, ...forFirefox } = manifest;
write(firefoxDir, {
  ...forFirefox,
  browser_specific_settings: {
    // 140 (desktop) / 142 (Android): the first versions that support data_collection_permissions, which addons.mozilla.org
    // requires; Scan QR also needs 126+ (tabs.captureVisibleTab with activeTab). 140 is the current extended-support release.
    gecko: { id: 'extension@otpgenerator.com', strict_min_version: '140.0', data_collection_permissions: { required: ['none'] } },
    gecko_android: { strict_min_version: '142.0' },
  },
});

writeFileSync(join(testDir, 'test-sw.js'), '// test build only\n');
write(testDir, { ...manifest, host_permissions: ['<all_urls>'], background: { service_worker: 'test-sw.js' } });

// 6. Store zips (files at the zip root, as the stores expect).
mkdirSync(zips, { recursive: true });
const PACKAGE_FILES = ['manifest.json', 'popup.html', 'options.html', 'assets', 'icons', 'fonts', 'THIRD_PARTY_NOTICES.txt'];
function zip(file, dir, entries) {
  if (existsSync(file)) rmSync(file);
  // Windows' own bsdtar writes real zip files (-a); the GNU tar that Git Bash puts first on PATH cannot.
  if (process.platform === 'win32') execFileSync(join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe'), ['-a', '-c', '-f', file, '-C', dir, ...entries]);
  else execFileSync('zip', ['-r', '-q', file, ...entries], { cwd: dir });
}
for (const [name, dir] of [['chrome', chromeDir], ['firefox', firefoxDir]]) {
  const file = join(zips, `otp-generator-${name}-${manifest.version}.zip`);
  zip(file, dir, PACKAGE_FILES);
  console.log(`${name}: ${file}`);
}

// 7. Source code for addons.mozilla.org (its reviewers rebuild bundled code and compare it with the package).
const SOURCE_FILES = [
  'package.json', 'package-lock.json', 'tsconfig.json', 'scripts/build-extension.mjs',
  'extension/manifest.json', 'extension/popup.html', 'extension/popup.css', 'extension/popup.ts',
  'extension/options.html', 'extension/options.css', 'extension/options.ts', 'extension/tokens.css',
  'extension/store.ts', 'extension/vault.ts', 'extension/backup.ts',
  'extension/qr.ts', 'extension/qr-scan.ts', 'extension/qr-worker.ts', 'extension/env.d.ts',
  'src/lib/otp.ts', 'src/lib/extract.ts',
  'public/favicon.svg', 'public/fonts/Geist-Variable.woff2', 'public/fonts/GeistMono-Variable.woff2',
];
const stage = join(dist, 'source');
rmSync(stage, { recursive: true, force: true });
for (const f of SOURCE_FILES) { mkdirSync(dirname(join(stage, f)), { recursive: true }); cpSync(join(root, f), join(stage, f)); }
writeFileSync(join(stage, 'README.md'), `# OTP Generator browser extension ${manifest.version}: build instructions for reviewers

Built on Windows 11 x64 with Node.js ${process.versions.node} and npm 11. Any recent Node.js 22+ on Linux or macOS works too.

1. \`npm ci\`
2. \`npm run build:ext\`

The Firefox package is written to \`dist-extension/firefox/\` and zipped to \`extension-build/otp-generator-firefox-${manifest.version}.zip\`.
On Linux the zip step uses the \`zip\` command (\`sudo apt-get install zip\`); \`dist-extension/firefox/\` is complete before that step.

What the build does (scripts/build-extension.mjs):
- bundles extension/popup.ts and extension/options.ts (with store.ts, vault.ts, backup.ts, qr.ts, qr-scan.ts, the qr-worker.ts Web Worker and src/lib/otp.ts, src/lib/extract.ts) with Vite;
- renders icons/*.png from public/favicon.svg with @resvg/resvg-js and copies the Geist fonts from public/fonts;
- writes THIRD_PARTY_NOTICES.txt from the licence files of the npm packages jsqr and geist.

The only third-party code in the bundle is jsQR ${ver('jsqr')} from npm, unmodified. No code is downloaded or evaluated at run time,
and the extension makes no network requests.
`);
const srcZip = join(zips, `otp-generator-source-${manifest.version}.zip`);
zip(srcZip, stage, ['README.md', ...new Set(SOURCE_FILES.map((f) => f.split('/')[0]))]);
console.log(`source: ${srcZip}`);
