import { verifySDJWT } from '@meeco/sd-jwt';
import * as jose from 'jose';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
const cases = JSON.parse(fs.readFileSync('/tmp/sdjwt_nokb.json','utf8'));
let shown = false;
for (const c of cases) {
  const key = await jose.importJWK(JSON.parse(c.issuer_pub), 'ES256');
  const verifier = async (data) => {
    if (!shown) { shown = true; console.log(`   [diag] verifier data segs=${String(data).split('.').length} head=${String(data).slice(0,28)}`); }
    try { await jose.compactVerify(data, key); return true; } catch { return false; }
  };
  const getHasher = async () => (data) => Buffer.from(createHash('sha256').update(data).digest()).toString('base64url');
  try {
    const p = await verifySDJWT(c.pres, verifier, getHasher);
    console.log(`${c.id.padEnd(34)} exp=${c.expected.padEnd(6)} -> ACCEPT  claims=${Object.keys(p).join(',')}`);
  } catch(e) {
    console.log(`${c.id.padEnd(34)} exp=${c.expected.padEnd(6)} -> REJECT  ${String(e.message).replace(/\s+/g,' ').slice(0,55)}`);
  }
}
