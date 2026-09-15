// Subprocess verifier for the @sd-jwt/core (SD-JWT JS) library.
//
// Protocol: read one JSON request from stdin:
//   { "presentation": "<compact sd-jwt>", "issuer_pub": "<JWK json>",
//     "aud": <str|null>, "nonce": <str|null> }
// Write one JSON line to stdout:
//   { "decision": "accept"|"reject"|"error", "reason": "...", "payload": {...}|null }
//
// The issuer signature is verified with the supplied issuer public JWK (ES256);
// the KB-JWT (if any) is verified against the cnf.jwk in the SD-JWT payload.
import { SDJwtInstance, SDJWTException } from '@sd-jwt/core';
import * as jose from 'jose';
import { createHash } from 'node:crypto';

const HASH = { 'sha-256': 'sha256', 'sha-384': 'sha384', 'sha-512': 'sha512' };

function hasher(data, alg) {
  const h = createHash(HASH[alg] || 'sha256');
  h.update(Buffer.from(data));
  return new Uint8Array(h.digest());
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const req = JSON.parse(await readStdin());
  const issuerKey = await jose.importJWK(JSON.parse(req.issuer_pub), 'ES256');

  const verifier = async (data, sig) => {
    try { await jose.compactVerify(`${data}.${sig}`, issuerKey); return true; }
    catch { return false; }
  };
  const kbVerifier = async (data, sig, payload) => {
    const jwk = payload && payload.cnf && payload.cnf.jwk;
    if (!jwk) return false;
    try {
      const hk = await jose.importJWK(jwk, 'ES256');
      await jose.compactVerify(`${data}.${sig}`, hk);
      return true;
    } catch { return false; }
  };

  const sdjwt = new SDJwtInstance({ hasher, verifier, kbVerifier });

  const options = {};
  if (req.nonce) options.keyBindingNonce = req.nonce;
  if (req.aud) options.expectedKeyBindingAudience = req.aud;
  if (req.keyBindingMaxAgeSeconds) options.keyBindingMaxAgeSeconds = req.keyBindingMaxAgeSeconds;
  if (req.requiredClaimKeys) options.requiredClaimKeys = req.requiredClaimKeys;

  try {
    const res = await sdjwt.verify(req.presentation, options);
    process.stdout.write(JSON.stringify({
      decision: 'accept', reason: 'verified', payload: res.payload ?? null,
    }));
  } catch (err) {
    // SDJWTException / jose verification failures = clean validation refusal.
    const clean = (err instanceof SDJWTException) ||
                  /verification|signature|invalid|disclosure|digest|nonce|aud|kb|key binding/i
                    .test(err && err.message || '');
    process.stdout.write(JSON.stringify({
      decision: clean ? 'reject' : 'error',
      reason: `${err && err.name}: ${err && err.message}`,
      payload: null,
    }));
  }
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({
    decision: 'error', reason: `fatal: ${err && err.message}`, payload: null,
  }));
});
