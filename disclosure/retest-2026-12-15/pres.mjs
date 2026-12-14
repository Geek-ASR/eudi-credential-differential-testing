// Subprocess verifier for @owf/mdoc — the OpenWallet Foundation successor to the now
// archived/deprecated @auth0/mdl (auth0-lab/mdl README: "Development has moved to ...
// openwallet-foundation-labs/mdoc-ts").
//
// WHY THIS ADAPTER EXISTS
// -----------------------
// D-10 (duplicate digestID) and D-11 (unsigned envelope docType) were found against
// @auth0/mdl 3.0.1, which can no longer be fixed upstream. The honest question for the
// paper is whether those defects survive in the maintained successor. Reading `main`
// suggested both were fixed — but `main` is not what anyone installs: the fixes sit
// beside 20 unreleased .changeset files. This adapter therefore runs against a
// *version-selectable* package so 0.7.0 (npm `latest`) and 0.8.0-alpha can be measured
// side by side rather than inferred from source.
//
// LIFECYCLE
// ---------
// Our mdoc issuance artifacts are {version, status, documents:[{docType, issuerSigned}]}
// with NO deviceSigned. @owf/mdoc's DeviceResponse.verify() iterates documents and calls
// `document.deviceSigned.deviceAuth.verify(...)` *unguarded* (verified in both 0.7.0 and
// the alpha bundle), so it throws on property access before emitting any issuer-level
// assessment. We therefore drive IssuerSigned.verify() directly, which is also the
// lifecycle pyMDOC-CBOR uses — keeping the comparison apples-to-apples.
//
// Consequence for D-11, stated plainly: the envelope docType check lives in
// DeviceResponse.verify(), *after* that unguarded device-auth call. For an issuance
// artifact it is structurally unreachable through the public API in BOTH versions. We
// still probe DeviceResponse.decode()/verify() and report what happens, so the claim is
// measured rather than assumed.
//
// Protocol:
//   stdin : {issuer_signed_b64, presentation, trusted_roots_der_b64:[], use_anchor, pkg}
//   stdout: {decision, reason, checks:{passed,failed}, devresp_probe}
// MUST be first: @peculiar/x509's CJS build loads tsyringe, which refuses to
// initialise without a reflect polyfill on the entry point.
import 'reflect-metadata';
import { createRequire } from 'node:module';
import { webcrypto } from 'node:crypto';
import { p256 } from '@noble/curves/nist.js';
import * as x509 from '@peculiar/x509';
import { X509Certificate } from '@peculiar/x509';
import { importX509, exportJWK } from 'jose';

const require = createRequire(import.meta.url);

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

function out(o) { process.stdout.write(JSON.stringify(o)); }

// The two categories pyMDOC-CBOR's lifecycle can be compared on, matching the scope
// rule already used for the @auth0/mdl adapter.
const IN_SCOPE = new Set(['ISSUER_AUTH', 'DATA_INTEGRITY']);

function buildContext(mod) {
  const { CoseKey } = mod;
  const coseAlgToJwk = { '-7': 'ES256', '-35': 'ES384', '-36': 'ES512' };

  const subjectField = ({ certificate, field }) => {
    const cert = new X509Certificate(new Uint8Array(certificate));
    return cert.subjectName.getField(field);
  };

  return {
    fetch,
    crypto: {
      random: (length) => webcrypto.getRandomValues(new Uint8Array(length)),
      digest: async ({ digestAlgorithm, bytes }) => {
        const d = await webcrypto.subtle.digest(digestAlgorithm, bytes);
        return new Uint8Array(d);
      },
      // Only used for device MAC key derivation; unreachable on the issuer-signed path.
      hdkf: async () => { throw new Error('hdkf not implemented (device auth out of scope)'); },
    },
    cose: {
      sign1: {
        sign: async () => { throw new Error('sign not implemented (verify-only adapter)'); },
        verify: async ({ signature, key, toBeVerified }) => {
          const pub = key instanceof CoseKey ? key.publicKey : key;
          // lowS:false mirrors the upstream reference context in mdoc-ts tests/context.ts.
          return p256.verify(signature, toBeVerified, pub, { lowS: false });
        },
      },
      mac0: {
        authenticate: async () => { throw new Error('mac0 not implemented (device auth out of scope)'); },
        verify: async () => { throw new Error('mac0 not implemented (device auth out of scope)'); },
      },
    },
    x509: {
      // 0.7.0 calls getIssuerNameField; the alpha renames it to getSubjectNameField
      // (changeset `issuer-certificate-subject`). Both are supplied so one shim serves
      // both versions. Both read the SUBJECT DN, because the check text in 0.7.0 reads
      // "...must be present in the issuer certificate's subject distinguished name".
      getIssuerNameField: subjectField,
      getSubjectNameField: subjectField,
      getPublicKey: async ({ certificate, algorithm }) => {
        const cert = new X509Certificate(new Uint8Array(certificate));
        const alg = coseAlgToJwk[String(algorithm)] ?? 'ES256';
        const key = await importX509(cert.toString(), alg, { extractable: true });
        return CoseKey.fromJwk(await exportJWK(key));
      },
      verifyCertificateChain: async ({ trustedCertificates, x5chain }) => {
        const { X509Certificate: XC } = await import('node:crypto');
        const leaf = new XC(Buffer.from(x5chain[x5chain.length - 1]));
        const root = (trustedCertificates ?? []).find((t) => { const r = new XC(Buffer.from(t)); return leaf.checkIssued(r) && leaf.verify(r.publicKey); });
        if (!root) throw new Error('leaf not issued by a trusted root');
        return { chain: [...x5chain, root] };
      },
      getCertificateData: async ({ certificate }) => {
        const cert = new X509Certificate(new Uint8Array(certificate));
        return {
          issuerName: cert.issuerName.toString(),
          subjectName: cert.subjectName.toString(),
          serialNumber: cert.serialNumber,
          thumbprint: Buffer.from(await cert.getThumbprint()).toString('hex'),
          notBefore: cert.notBefore,
          notAfter: cert.notAfter,
          pem: cert.toString(),
        };
      },
    },
  };
}


import { createPrivateKey, sign as nsign } from 'node:crypto';
const mod = require('@owf/mdoc'); const { DeviceResponse, SessionTranscript } = mod;
const inp = JSON.parse(await readStdin());
const key = createPrivateKey({ key: inp.device_jwk, format: 'jwk' });
const ctx = buildContext(mod);
const st = await SessionTranscript.forOid4Vp({ clientId: 'x509_san_dns:verifier.example', responseUri: 'https://verifier.example/r', nonce: 'n-test-1234567890' }, ctx);
const PLACE = Buffer.alloc(64, 0xA5);
async function run(b64) {
  let buf = Buffer.from(b64, 'base64'); let checks = [], tbs = null, thrown = null;
  const orig = ctx.cose.sign1.verify;
  const go = async () => { checks = []; thrown = null; try { const dr = DeviceResponse.decode(new Uint8Array(buf));
    await dr.verify({ sessionTranscript: st, trustedCertificates: [{ issuance: [new Uint8Array(Buffer.from(inp.root, 'base64'))] }], disableStatusValidation: true, status: { disableValidation: true }, onCheck: (c) => checks.push(c) }, ctx); } catch (e) { thrown = String(e && e.message).slice(0, 300); } };
  ctx.cose.sign1.verify = async (a) => { if (Buffer.from(a.signature).equals(PLACE)) tbs = Buffer.from(a.toBeVerified); return orig(a); };
  await go();
  if (tbs) { const sig = nsign('sha256', tbs, { key, dsaEncoding: 'ieee-p1363' }); const i = buf.indexOf(PLACE); sig.copy(buf, i); await go(); }
  ctx.cose.sign1.verify = orig;
  const f = checks.filter((c) => c.status === 'FAILED').map((c) => `${c.category}: ${c.check} ${c.reason && c.reason !== c.check ? '[' + c.reason + ']' : ''}`);
  return { decision: thrown || f.length ? 'REJECT' : 'ACCEPT', resigned: Boolean(tbs), passed: checks.filter((c) => c.status === 'PASSED').length, devsig: checks.find((c) => /Device signature/.test(c.check))?.status, failed: f, thrown };
}
for (const [n, b] of Object.entries(inp.docs)) console.log(n, JSON.stringify(await run(b)));
