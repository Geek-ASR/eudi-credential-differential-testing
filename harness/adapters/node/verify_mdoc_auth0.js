// Subprocess verifier for @auth0/mdl (ISO 18013-5), an implementation independent of
// pyMDOC-CBOR.
//
// LIFECYCLE MISMATCH (see lab-notebook): @auth0/mdl.verify() validates a full
// DeviceResponse and therefore also demands DeviceAuth + SessionTranscript, whereas
// pyMDOC-CBOR validates an issuer-signed document. Our corpus holds issuance artifacts,
// so a raw pass/fail comparison would be apples-to-oranges. We therefore collect
// per-check assessments via the onCheck callback and judge ONLY the ISSUER_AUTH and
// DATA_INTEGRITY categories, treating DEVICE_AUTH / DOCUMENT_FORMAT as out of scope.
// Device auth and SessionTranscript replay (MD-6/MD-7) need a DeviceResponse corpus.
//
// Protocol:
//   stdin : {presentation: <b64 CBOR>, trusted_roots_der_b64: [<b64 DER>, ...]}
//   stdout: {decision:"accept"|"reject"|"error", reason, checks:{passed,failed}}
import { Verifier } from '@auth0/mdl';

// Issuance artifacts carry no DeviceAuth, so device checks are out of scope for them.
// When the case supplies a SessionTranscript it is a presentation artifact, and
// DEVICE_AUTH becomes exactly what we are measuring (MD-6 / MD-7).
const BASE_SCOPE = ['ISSUER_AUTH', 'DATA_INTEGRITY'];

function derToPem(b64) {
  return `-----BEGIN CERTIFICATE-----\n${b64.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----`;
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const req = JSON.parse(await readStdin());
  const roots = (req.trusted_roots_der_b64 || []).map(derToPem);
  if (roots.length === 0) {
    // @auth0/mdl cannot construct a Verifier without trust anchors; an anchor-less
    // configuration is unrepresentable in this API. The harness skips such cases.
    process.stdout.write(JSON.stringify({
      decision: 'error', reason: 'unrepresentable: Verifier requires trust anchors',
    }));
    return;
  }

  const bytes = new Uint8Array(Buffer.from(req.presentation, 'base64'));
  const transcript = req.session_transcript_b64
    ? Buffer.from(req.session_transcript_b64, 'base64') : undefined;
  const inScope = new Set(transcript ? [...BASE_SCOPE, 'DEVICE_AUTH'] : BASE_SCOPE);

  const checks = [];
  let thrown = null;
  try {
    const opts = { onCheck: (a) => checks.push(a) };
    if (transcript) opts.encodedSessionTranscript = transcript;
    await new Verifier(roots).verify(bytes, opts);
  } catch (e) {
    // Expected for issuance artifacts: DEVICE_AUTH throws *after* the in-scope
    // assessments have been collected. A throw *before* any assessment is a different
    // thing entirely (the document was refused outright), so keep the message —
    // otherwise the harness cannot tell an early rejection from a crash.
    thrown = (e && e.message) || String(e);
  }

  const scoped = checks.filter((c) => inScope.has(c.category));
  const failed = scoped.filter((c) => c.status === 'FAILED');
  const passed = scoped.filter((c) => c.status === 'PASSED');

  if (scoped.length === 0) {
    // A throw carrying a validation message means the document was refused outright,
    // before any assessment could be emitted — that is a clean REJECT, not a crash.
    // Classifying it as ERROR would record correct behaviour as a robustness failure.
    // ERROR is reserved for the case where we get no signal at all.
    if (thrown) {
      process.stdout.write(JSON.stringify({
        decision: 'reject',
        reason: `refused before assessments: ${String(thrown).replace(/\s+/g, ' ').slice(0, 200)}`,
      }));
      return;
    }
    process.stdout.write(JSON.stringify({
      decision: 'error', reason: 'no in-scope assessments produced and nothing thrown',
    }));
    return;
  }

  process.stdout.write(JSON.stringify({
    decision: failed.length === 0 ? 'accept' : 'reject',
    reason: failed.length
      ? failed.map((f) => `${f.category}/${f.id}: ${String(f.reason || '').replace(/\s+/g, ' ')}`).join(' | ').slice(0, 300)
      : `${passed.length} in-scope checks passed`,
    checks: { passed: passed.length, failed: failed.length },
  }));
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({
    decision: 'error', reason: `fatal: ${err && err.message}`,
  }));
});
