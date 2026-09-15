import { Verifier } from '@auth0/mdl';
import fs from 'node:fs';
const b = JSON.parse(fs.readFileSync('/tmp/mdoc_blobs.json','utf8'));
const pem = d => `-----BEGIN CERTIFICATE-----\n${d.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----`;
const anchor = pem(b.anchor);
for (const [name, blob] of [['legit',b.legit],['attacker',b.attacker],['expired',b.expired]]) {
  const bytes = new Uint8Array(Buffer.from(blob,'base64'));
  try { await new Verifier([anchor]).verify(bytes); console.log(`${name.padEnd(9)} anchored -> ACCEPT`); }
  catch(e){ console.log(`${name.padEnd(9)} anchored -> REJECT: ${String(e.message).replace(/\s+/g,' ').slice(0,95)}`); }
}
