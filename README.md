# code2fa-totp

The TOTP engine behind **[Code2FA](https://code2fa.co)** – a free online 2FA code generator.
Zero dependencies, ~10 KB, runs in any modern browser and in Node.js 19+ using the Web Crypto API.

- TOTP / HOTP per **RFC 6238 / RFC 4226** – SHA1, SHA256, SHA512, 6–8 digits, any period
- **Steam Guard** codes
- Parses plain Base32 keys (spaces/lowercase OK), `ID|Pass|2FA` lines, `email|pass|key`, `otpauth://` links
- Decodes and **encodes Google Authenticator export QR** (`otpauth-migration://`, 10 accounts per QR)
- Imports **Aegis, 2FAS, Bitwarden** JSON; exports Aegis JSON and `otpauth://` lists
- Verified against all 18 RFC 6238 Appendix B test vectors

## Usage

```js
import { parseLine, genCode, stepOf } from './totp.js';

const defaults = { algo: 'SHA1', digits: 6, period: 30, steam: false };
const [account] = parseLine('JBSW Y3DP EHPK 3PXP', defaults);
const code = await genCode(account, stepOf(Date.now(), account.period));
console.log(code); // e.g. "282760"
```

Bulk input (one account per line, any supported format):

```js
import { parseInput } from './totp.js';
const accounts = parseInput(`user1|pass1|JBSWY3DPEHPK3PXP
otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub`, defaults);
```

## Test

```bash
node test.mjs
```

## Don't want to code? Use the web app

**[code2fa.co](https://code2fa.co)** – paste keys or scan a QR code, get live codes. Keys never leave your browser.
Also available in [Tiếng Việt](https://code2fa.co/vi/), [中文](https://code2fa.co/zh/), [Русский](https://code2fa.co/ru/), [Español](https://code2fa.co/es/).

Need codes from a script? Free HTTP API: `GET https://api.code2fa.co/tok/{KEY}` → `{"token":"123456"}` ([docs](https://code2fa.co/api/)).

## Security note

A 2FA secret is as sensitive as a password. This library never sends keys anywhere; if you use the hosted API instead, the key is processed in memory and not stored.

## License

MIT © 2026 Code2FA

## Guides

- [How to get a 2FA code](https://code2fa.co/blog/how-to-get-a-2fa-code/)
- [2FA code not working? 7 causes](https://code2fa.co/blog/2fa-code-not-working/)
- [Get 2FA codes with an API or code](https://code2fa.co/blog/2fa-code-api-python-javascript/)
- [Steam Guard codes](https://code2fa.co/blog/steam-guard-code/)
- All guides: https://code2fa.co/blog/ · Tiếng Việt: https://code2fa.co/vi/blog/ · Русский: https://code2fa.co/ru/blog/
