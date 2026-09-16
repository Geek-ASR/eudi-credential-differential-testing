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
      verifyCertificateChain: async ({ trustedCertificates, x5chain, now }) => {
        if (!x5chain || x5chain.length === 0) throw new Error('Certificate chain is empty');
        const leaf = new x509.X509Certificate(new Uint8Array(x5chain[0]));
        const pool = [...x5chain, ...(trustedCertificates ?? [])]
          .map((c) => new x509.X509Certificate(new Uint8Array(c)));
        const builder = new x509.X509ChainBuilder({ certificates: pool });
        // peculiar's signature is build(cert, crypto?) — the second argument is a Crypto,
        // NOT a date. Chain-time validity is therefore not enforced by the builder here,
        // which matches the upstream reference context in mdoc-ts tests/context.ts. The
        // library performs its own date checks via getCertificateData/validityInfo.
        void now;
        const built = await builder.build(leaf);
        const chain = built.reverse();
        const trusted = (trustedCertificates ?? [])
          .map((c) => new x509.X509Certificate(new Uint8Array(c)));
        if (trusted.length && !chain.some((c) => trusted.some((t) => c.equal(t)))) {
          throw new Error('No trusted certificate was found while validating the X.509 chain');
        }
        return { chain: chain.map((c) => new Uint8Array(c.rawData)) };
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

async function main() {
  const req = JSON.parse(await readStdin());
  const pkg = req.pkg || '@owf/mdoc';
  const mod = require(pkg);
  const { IssuerSigned, DeviceResponse } = mod;
  const ctx = buildContext(mod);

  const roots = (req.trusted_roots_der_b64 || [])
    .map((b) => new Uint8Array(Buffer.from(b, 'base64')));

  // Probe the DeviceResponse path purely to record, as evidence, whether the
  // envelope-docType check (D-11) is reachable for an issuance artifact.
  let devresp_probe = null;
  try {
    const dr = DeviceResponse.decode(new Uint8Array(Buffer.from(req.presentation, 'base64')));
    try {
      await dr.verify({
        sessionTranscript: new Uint8Array(0),
        trustedCertificates: roots.length ? [{ issuance: roots }] : [],
        disableCertificateChainValidation: !req.use_anchor,
        disableStatusValidation: true,
        onCheck: () => {},
      }, ctx);
      devresp_probe = 'verify-completed';
    } catch (e) {
      devresp_probe = `verify-threw: ${String(e && e.message).slice(0, 120)}`;
    }
  } catch (e) {
    devresp_probe = `decode-threw: ${String(e && e.message).slice(0, 120)}`;
  }

  if (!req.issuer_signed_b64) {
    return out({ decision: 'error', reason: 'no issuerSigned in presentation', devresp_probe });
  }

  const checks = [];
  let thrown = null;
  try {
    const isg = IssuerSigned.decode(new Uint8Array(Buffer.from(req.issuer_signed_b64, 'base64')));
    await isg.verify({
      verificationCallback: (a) => checks.push(a),
      trustedCertificates: roots.length ? [{ issuance: roots }] : [],
      // @owf/mdoc's DEFAULT is anchored verification: chain validation is on unless
      // explicitly disabled. We therefore always supply the legitimate anchor, exactly
      // as the @auth0/mdl adapter does, and skip the anchor-less operator as
      // unrepresentable-as-a-default (see MdocOwfAdapter.skip_operators).
      //
      // MEASURED, not assumed: passing disableCertificateChainValidation:true in 0.7.0
      // still emits a FAILED 'Unable to determine a trusted issuance chain' check, so
      // the opt-out rejects even a valid credential — the anchor-less mode is degenerate
      // in this release. The alpha changes this (changeset
      // `optional-trusted-issuance-chain`), which is itself a version-to-version finding.
      // No status list in the corpus; enabling this would add network I/O.
      disableStatusValidation: true,
    }, ctx);
  } catch (e) {
    thrown = (e && e.message) || String(e);
  }

  const scoped = checks.filter((c) => IN_SCOPE.has(c.category));
  const failed = scoped.filter((c) => c.status === 'FAILED');
  const passed = scoped.filter((c) => c.status === 'PASSED');

  if (scoped.length === 0) {
    // Same rule as the @auth0/mdl adapter: a throw carrying a validation message is a
    // refusal, not a crash. Classifying it ERROR would record correct behaviour as a
    // robustness failure.
    if (thrown) {
      return out({
        decision: 'reject',
        reason: `refused before assessments: ${String(thrown).replace(/\s+/g, ' ').slice(0, 200)}`,
        devresp_probe,
      });
    }
    return out({ decision: 'error', reason: 'no in-scope assessments and nothing thrown', devresp_probe });
  }

  // A throw AFTER some checks have passed means verification did not run to completion.
  // Treating that as an accept would record an aborted verification as a clean pass —
  // the same class of bug that once hid D-11 in the @auth0/mdl adapter. An incomplete
  // verification that ends in a validation error is a refusal, not an acceptance.
  if (thrown && failed.length === 0) {
    return out({
      decision: 'reject',
      reason: `incomplete after ${passed.length} passed check(s): ${String(thrown).replace(/\s+/g, ' ').slice(0, 200)}`,
      checks: { passed: passed.length, failed: failed.length },
      thrown: String(thrown).slice(0, 200),
      devresp_probe,
    });
  }

  out({
    decision: failed.length === 0 ? 'accept' : 'reject',
    reason: failed.length
      ? failed.map((f) => `${f.category}: ${String(f.check || '').replace(/\s+/g, ' ')}`).join(' | ').slice(0, 300)
      : `${passed.length} in-scope checks passed`,
    checks: { passed: passed.length, failed: failed.length },
    thrown: thrown ? String(thrown).slice(0, 200) : undefined,
    devresp_probe,
  });
}

main().catch((err) => out({ decision: 'error', reason: `fatal: ${err && err.message}` }));
