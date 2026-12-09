# Changelog

## 1.0.0 (2026-11-21)

First public version, in the Chrome Web Store.

- 2FA codes from a secret key, an `otpauth://` link, the QR code on the page, a pasted QR picture or a Google
  Authenticator export
- TOTP and HOTP with 6 or 8 digits, 30 or 60 seconds, SHA-1, SHA-256 or SHA-512
- Keys kept until the browser closes, on this computer, or on this computer locked with a password (AES-256-GCM)
- Encrypted and plain backups; imports from Aegis, 2FAS, Bitwarden and andOTP
- Search, rename, reorder, undo; light and dark mode
