import { DeviceResponse, Verifier, parse } from '@auth0/mdl';
import * as jose from 'jose';
import fs from 'node:fs';

const d = JSON.parse(fs.readFileSync('/tmp/devresp.json','utf8'));
const tsA = Buffer.from(d.tsA,'base64'), tsB = Buffer.from(d.tsB,'base64');
const DOCTYPE = 'eu.europa.ec.eudiw.pid.1';
const mdoc = parse(new Uint8Array(Buffer.from(d.mdoc,'base64')));

const pd = {
  id: 'pid-request',
  input_descriptors: [{
    id: DOCTYPE,
    format: { mso_mdoc: { alg: ['ES256'] } },
    constraints: {
      limit_disclosure: 'required',
      fields: [{ path: [`$['${DOCTYPE}']['given_name']`], intent_to_retain: false }],
    },
  }],
};

async function build(key, ts) {
  return (await DeviceResponse.from(mdoc)
    .usingPresentationDefinition(pd)
    .usingSessionTranscriptBytes(ts)
    .authenticateWithSignature(key, 'ES256')
    .sign()).encode();
}

async function check(label, bytes, ts) {
  const checks = [];
  try {
    await new Verifier([d.ca_pem]).verify(new Uint8Array(bytes),
      { encodedSessionTranscript: ts, onCheck: a => checks.push(a) });
  } catch { /* assessments still collected */ }
  const dev = checks.filter(c => c.category === 'DEVICE_AUTH');
  const iss = checks.filter(c => c.category === 'ISSUER_AUTH');
  const df = dev.filter(c => c.status === 'FAILED');
  console.log(`${label.padEnd(28)} DEVICE_AUTH ${dev.filter(c=>c.status==='PASSED').length}P/${df.length}F`
    + `  ISSUER_AUTH ${iss.filter(c=>c.status==='PASSED').length}P/${iss.filter(c=>c.status==='FAILED').length}F`
    + (df.length ? `  -> ${df.map(f=>f.id).join(',')}` : ''));
}

try {
  const good = await build(d.device_jwk, tsA);
  console.log('GATE: DeviceResponse built, bytes =', good.length, '\n');
  await check('valid (transcript A)', good, tsA);
  await check('MD-7 replay (verify w/ B)', good, tsB);

  const { privateKey } = await jose.generateKeyPair('ES256', { extractable: true });
  const rogue = await jose.exportJWK(privateKey);
  const bad = await build(rogue, tsA);
  await check('MD-6 wrong device key', bad, tsA);
} catch (e) {
  console.log('BUILD FAILED:', String(e.message).slice(0,160));
}
