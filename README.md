# OTP Generator: 2FA codes in your browser

[![CI](https://github.com/shahzaibmalik59/otp-generator-extension/actions/workflows/ci.yml/badge.svg)](https://github.com/shahzaibmalik59/otp-generator-extension/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/jhcdeolppbenjgaodlfjajclglodhbcf?label=Chrome%20Web%20Store)](https://chromewebstore.google.com/detail/otp-generator-2fa-authent/jhcdeolppbenjgaodlfjajclglodhbcf)

A browser extension that shows two-factor authentication (2FA) codes from a secret key or from the QR code on your
screen: the same codes an authenticator app shows. Keys stay in your browser, and the extension makes no network requests.

![Scan the 2FA QR code on the page](docs/scan.jpg)

## Install

- **Chrome, Edge, Brave and other Chromium browsers:** [Chrome Web Store](https://chromewebstore.google.com/detail/otp-generator-2fa-authent/jhcdeolppbenjgaodlfjajclglodhbcf)
- **Firefox:** not in the Firefox store yet. Build it (see below), open `about:debugging` > *This Firefox* > *Load
  Temporary Add-on*, and choose `dist-extension/firefox/manifest.json`.

## What it does

- Scans the 2FA QR code on the page you are looking at, when you press the button
- Reads a secret key, an `otpauth://` link, a pasted picture of a QR code, or a Google Authenticator *Transfer accounts* export
- Time-based (TOTP, RFC 6238) and counter-based (HOTP, RFC 4226) codes: 6 or 8 digits, 30 or 60 seconds, SHA-1, SHA-256 or SHA-512
- Keeps your codes until you close the browser (the default), on this computer, or on this computer locked with a password
- Saves encrypted or plain backups, and imports unencrypted exports from Aegis, 2FAS, Bitwarden and andOTP
- Search, rename and reorder; light and dark mode

| Private by default | Backups |
|---|---|
| ![Where keys are kept](docs/private.jpg) | ![Backup and import](docs/backup.jpg) |

## Privacy and permissions

| Permission | Used for |
|---|---|
| `activeTab` | One picture of the visible page, only when you press *Scan QR code on this page* |
| `storage` | Keeping your keys for as long as you choose, and a few settings |

There are no host permissions, content scripts, background scripts, analytics or ads, and no code is loaded from the
internet. The only `fetch` in the source ([extension/qr.ts](extension/qr.ts)) turns the `data:` picture from the scan
into a blob inside the browser; it does not use the network.

**Where keys are kept** ([extension/store.ts](extension/store.ts), [extension/vault.ts](extension/vault.ts)):

- *Until you close the browser* (default): `storage.session`, which is kept in memory.
- *On this computer*: `storage.local`.
- *On this computer, locked with a password*: `storage.local`, encrypted with AES-256-GCM. The encryption key is derived
  from your password with PBKDF2-SHA-256 (600,000 rounds) and a random salt. The password itself is never stored.
- `storage.sync` is never used, so keys are not copied to your browser account.

## Check that the store version is this code

The build is reproducible: it writes exactly the files of the package uploaded to the Chrome Web Store. Their SHA-256
hashes are in [checksums](checksums), and [CI](.github/workflows/ci.yml) compares them with a fresh build on every push. To
check it yourself:

```bash
npm ci
npm run build
npm run verify
```

To check the copy you have installed, compare its files with the same list. The folder is
`Extensions/jhcdeolppbenjgaodlfjajclglodhbcf/` inside the *Profile Path* shown on `chrome://version`. Chrome adds a
`_metadata` folder, and the store can add fields such as `update_url` to `manifest.json`.

## Build and test

Node.js 22 or newer.

```bash
npm ci
npm run typecheck
npm test
npm run build
```

`npm run build` writes `dist-extension/chrome/`, `dist-extension/firefox/` and the store zips in `extension-build/`. To try
it, open `chrome://extensions`, turn on *Developer mode*, choose *Load unpacked* and pick `dist-extension/chrome/`.

The unit tests cover the RFC 4226 and RFC 6238 test vectors, the parser for pasted text (including random input),
encryption and backups. There are also browser tests (Chromium or Microsoft Edge):

```bash
npm install --no-save playwright qrcode-generator@1.4.4
CHROMIUM_PATH=/path/to/chromium node extension/checks/e2e.mjs dist-extension/chrome-test node_modules/qrcode-generator test-results
```

## Code map

| File | What it does |
|---|---|
| `extension/popup.ts` | The popup: codes, countdown, search, rename, reorder, lock screen |
| `extension/options.ts` | Settings page: where keys are kept, password, backup and import |
| `extension/store.ts` | Saving and loading keys in each mode |
| `extension/vault.ts` | Password encryption (Web Crypto) |
| `extension/backup.ts` | Backup files and imports from other apps |
| `extension/qr.ts`, `qr-worker.ts`, `qr-scan.ts` | Finding and reading QR codes in a Web Worker ([jsQR](https://github.com/cozmo/jsQR)) |
| `src/lib/otp.ts` | TOTP and HOTP, Base32, `otpauth://` links, Google Authenticator exports |
| `src/lib/extract.ts` | Finding keys in pasted text |

## Feedback and security

Bug reports and ideas are welcome in [Issues](https://github.com/shahzaibmalik59/otp-generator-extension/issues). Never post a real
secret key, code or QR code. Report security problems privately: see [SECURITY.md](SECURITY.md).

The same codes without an extension: [otpgenerator.com](https://otpgenerator.com/), a free online 2FA code generator
with bulk codes, QR code to secret key and a Google Authenticator export decoder.

## License

[MIT](LICENSE). The package also contains [jsQR](https://github.com/cozmo/jsQR) (Apache-2.0) and the Geist fonts (SIL Open
Font License 1.1); the build writes their notices to `THIRD_PARTY_NOTICES.txt`.

OTP Generator is independent and not affiliated with Google, Microsoft or any other company named here.
