import { Verifier } from '@auth0/mdl';
import fs from 'node:fs';
const d = JSON.parse(fs.readFileSync('/tmp/mdoc_chain.json','utf8'));
const bytes = new Uint8Array(Buffer.from(d.legit,'base64'));
try {
  const mdoc = await new Verifier([d.ca_pem]).verify(bytes);
  console.log('GATE legit+properchain anchored -> ACCEPT  (fixture fixed; comparison now valid)');
} catch(e) {
  console.log('GATE legit+properchain anchored -> REJECT:', String(e.message).replace(/\s+/g,' ').slice(0,120));
}
