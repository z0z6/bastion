// Porównanie kryptografii WalletConnect z oficjalnymi bibliotekami:
//   node wc.mjs /tmp/bastion_wc_vectors.json
import fs from 'node:fs';
import * as u from '@walletconnect/utils';
import * as ra from '@walletconnect/relay-auth';
const v = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const eq = (a, b, what) => { if (a !== b) { console.error('MISMATCH', what, '\n', a, '\n', b); process.exit(1); } console.log('OK', what); };
eq(u.deriveSymKey(v.a_priv, v.b_pub), v.sym, 'klucz sesji X25519+HKDF');
eq(u.hashKey(v.sym), v.topic, 'temat = sha256(klucz)');
eq(u.decrypt({ symKey: v.sym, encoded: v.env }), v.msg, 'odszyfrowanie koperty typu 0');
const iv = Buffer.alloc(12, 9).toString('hex');
eq(u.encrypt({ symKey: v.sym, message: v.msg, iv }), v.env, 'szyfrowanie koperty bajt w bajt');
const kp = ra.generateKeyPair(Uint8Array.from(Buffer.from(v.seed, 'hex')));
const jwt = await ra.signJWT('abc', 'wss://relay.walletconnect.org', 86400, kp, 1700000000);
// porównujemy zdekodowane części (kolejność kluczy JSON w nagłówku/ładunku może się różnić)
const dec = (t) => { const [h, p, s] = t.split('.'); return [JSON.parse(Buffer.from(h, 'base64url')), JSON.parse(Buffer.from(p, 'base64url')), s]; };
const [h1, p1] = dec(jwt), [h2, p2] = dec(v.jwt);
eq(JSON.stringify(h1, Object.keys(h1).sort()), JSON.stringify(h2, Object.keys(h2).sort()), 'JWT nagłówek');
eq(JSON.stringify(p1, Object.keys(p1).sort()), JSON.stringify(p2, Object.keys(p2).sort()), 'JWT ładunek (did:key, aud, iat, exp)');
eq(await ra.verifyJWT(v.jwt), true, 'JWT Bastiona weryfikuje się w relay-auth');
