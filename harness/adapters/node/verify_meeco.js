// Subprocess verifier for @meeco/sd-jwt — an implementation independent of the
// @sd-jwt/* ("sd-jwt-js") lineage, used to triangulate cross-implementation findings.
//
// Protocol matches verify.js:
//   stdin : {presentation, issuer_pub, aud|null, nonce|null}
//   stdout: {decision:"accept"|"reject"|"error", reason, payload|null}
//
// NOTE (measured behaviour, reported in the paper): @meeco/sd-jwt's verifySDJWT takes
// no expected-aud / expected-nonce parameters. Key-Binding checking is delegated
// entirely to an optional `opts.kb.verifier` callback which receives only (data, key),
// so the library itself neither matches `aud`/`nonce` nor enforces KB freshness. We
// therefore verify the KB *signature* against the cnf key and record that aud/nonce
// enforcement is the caller's responsibility — a capability gap, not a failed check.
import { verifySDJWT } from '@meeco/sd-jwt';
import * as jose from 'jose';
import { createHash } from 'node:crypto';

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const req = JSON.parse(await readStdin());
  const issuerKey = await jose.importJWK(JSON.parse(req.issuer_pub), 'ES256');

  const verifier = async (data) => {
    try { await jose.compactVerify(data, issuerKey); return true; } catch { return false; }
  };
  const getHasher = async () => (data) =>
    Buffer.from(createHash('sha256').update(data).digest()).toString('base64url');

  // Supply the KB verifier ONLY when the case actually expects holder binding.
  // Passing opts.kb unconditionally makes @meeco/sd-jwt demand a cnf holder key and
  // reject legitimate KB-absent presentations ("No holder public key in SD-JWT") —
  // that would be a harness artifact, not library behaviour, and it would invalidate
  // the valid-baseline gate for this adapter.
  const expectsKb = Boolean(req.aud || req.nonce);
  const opts = expectsKb
    ? {
        kb: {
          verifier: async (data, key) => {
            try {
              const hk = await jose.importJWK(key, 'ES256');
              await jose.compactVerify(data, hk);
              return true;
            } catch { return false; }
          },
        },
      }
    : undefined;

  try {
    const payload = await verifySDJWT(req.presentation, verifier, getHasher, opts);
    process.stdout.write(JSON.stringify({
      decision: 'accept', reason: 'verified', payload: payload ?? null,
    }));
  } catch (err) {
    const msg = (err && err.message) || '';
    // @meeco/sd-jwt throws plain Errors for validation failures; treat parse/verify
    // failures as clean rejects and anything unexpected as ERROR (robustness signal).
    const clean = /disclos|digest|duplicate|verify|signature|invalid|jwt|key binding|kb/i.test(msg);
    process.stdout.write(JSON.stringify({
      decision: clean ? 'reject' : 'error',
      reason: `${err && err.name}: ${msg}`,
      payload: null,
    }));
  }
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({
    decision: 'error', reason: `fatal: ${err && err.message}`, payload: null,
  }));
});
