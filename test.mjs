import assert from 'node:assert/strict';
import { b32encode, genCode, stepOf, parseLine, migrationBatches } from './totp.js';
const te = s => new TextEncoder().encode(s);
const keys = { SHA1: b32encode(te('12345678901234567890')), SHA256: b32encode(te('12345678901234567890123456789012')), SHA512: b32encode(te('1234567890123456789012345678901234567890123456789012345678901234')) };
// RFC 6238 Appendix B test vectors (8 digits, 30 s)
const vectors = [[59,'94287082','46119246','90693936'],[1111111109,'07081804','68084774','25091201'],[1111111111,'14050471','67062674','99943326'],[1234567890,'89005924','91819424','93441116'],[2000000000,'69279037','90698825','38618901'],[20000000000,'65353130','77737706','47863826']];
let n = 0;
for (const [t, a, b, c] of vectors) for (const [algo, exp] of [['SHA1', a], ['SHA256', b], ['SHA512', c]]) {
  assert.equal(await genCode({ secret: keys[algo], algo, digits: 8, period: 30, type: 'totp' }, stepOf(t * 1000, 30)), exp, `RFC 6238 ${algo} t=${t}`); n++;
}
const D = { algo: 'SHA1', digits: 6, period: 30, steam: false };
assert.equal(parseLine('jbsw y3dp ehpk 3pxp', D)[0].secret, 'JBSWY3DPEHPK3PXP');
assert.equal(parseLine('user|pass|JBSWY3DPEHPK3PXP', D)[0].label, 'user | pass');
const e = parseLine('otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8&algorithm=SHA256&period=60', D)[0];
assert.ok(e.issuer === 'GitHub' && e.digits === 8 && e.algo === 'SHA256' && e.period === 60);
const accts = Array.from({ length: 12 }, (_, i) => ({ secret: b32encode(crypto.getRandomValues(new Uint8Array(20))), label: 'user' + i, issuer: 'Demo', algo: 'SHA1', digits: 6, period: 30, type: 'totp' }));
const back = migrationBatches(accts, 10).flatMap(b => parseLine(b, D));
assert.ok(back.length === 12 && back.every((x, i) => x.secret === accts[i].secret), 'Google Authenticator migration round trip');
console.log(`ok – ${n} RFC 6238 vectors + parser + migration tests passed`);
