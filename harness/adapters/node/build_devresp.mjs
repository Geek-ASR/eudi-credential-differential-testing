// Build a device-signed ISO 18013-5 DeviceResponse from an issued mdoc.
//
// The DeviceResponse builder exists only in JavaScript (@auth0/mdl), so the Python
// corpus shells out to this script to produce the presentation artifacts needed for
// MD-6 (device authentication) and MD-7 (SessionTranscript replay).
//
// Protocol:
//   stdin : {mdoc_b64, doctype, device_jwk, transcript_b64, disclose}
//   stdout: {device_response_b64} | {error}
import { DeviceResponse, parse } from '@auth0/mdl';

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const req = JSON.parse(await readStdin());
  const doctype = req.doctype;
  const disclose = req.disclose || 'given_name';

  const pd = {
    id: 'pid-request',
    input_descriptors: [{
      id: doctype,
      format: { mso_mdoc: { alg: ['ES256'] } },
      constraints: {
        limit_disclosure: 'required',
        fields: [{ path: [`$['${doctype}']['${disclose}']`], intent_to_retain: false }],
      },
    }],
  };

  const mdoc = parse(new Uint8Array(Buffer.from(req.mdoc_b64, 'base64')));
  const signed = await DeviceResponse.from(mdoc)
    .usingPresentationDefinition(pd)
    .usingSessionTranscriptBytes(Buffer.from(req.transcript_b64, 'base64'))
    .authenticateWithSignature(req.device_jwk, 'ES256')
    .sign();

  process.stdout.write(JSON.stringify({
    device_response_b64: Buffer.from(signed.encode()).toString('base64'),
  }));
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({ error: String(err && err.message).slice(0, 300) }));
});
