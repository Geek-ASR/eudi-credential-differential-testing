import { Verifier } from '@auth0/mdl';
import fs from 'node:fs';
const d = JSON.parse(fs.readFileSync('/tmp/mdoc_chain.json','utf8'));
for (const name of ['legit','attacker','expired']) {
  const checks = [];
  try { await new Verifier([d.ca_pem]).verify(new Uint8Array(Buffer.from(d[name],'base64')),
        { onCheck: a => checks.push(a) }); } catch (e) { /* DEVICE_AUTH will throw; ignore */ }
  const rel = checks.filter(c => c.category === 'ISSUER_AUTH' || c.category === 'DATA_INTEGRITY');
  const failed = rel.filter(c => c.status === 'FAILED');
  console.log(`\n${name}: ISSUER_AUTH+DATA_INTEGRITY ${rel.filter(c=>c.status==='PASSED').length} passed, ${failed.length} failed`);
  for (const f of failed) console.log(`   FAILED ${f.category}/${f.id}: ${String(f.reason||'').replace(/\s+/g,' ').slice(0,70)}`);
}
