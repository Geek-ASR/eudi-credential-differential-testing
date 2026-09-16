# GHSA private vulnerability report — pyMDOC-CBOR

**Status: PREPARED — NOT SUBMITTED.** Awaiting reporter approval.
Route: GitHub private vulnerability reporting on `IdentityPython/pyMDOC-CBOR`
(`private-vulnerability-reporting` → `{"enabled": true}`, re-verified 2026-09-17).
Canonical repo confirmed: `fork=false`, no parent, carries the `1.4.0` tag.

---

## Report title

`MdocCbor.verify()` skips issuer trust-anchor validation by default, and omits two further verification steps`

## Affected product

| Field | Value |
|---|---|
| Ecosystem | pip (PyPI) |
| Package | `pymdoccbor` |
| Affected versions | `<= 1.4.0` (1.4.0 is the latest release, published 2026-07-21) |
| Patched versions | none at time of report |
| Tested against | 1.4.0 |

## Severity — reporter's assessment

| Issue | Severity | CVSS v3.1 (proposed) | CWE |
|---|---|---|---|
| 1. Trust anchors off by default | **High** | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` (7.5) | CWE-295 Improper Certificate Validation |
| 2. MSO `validityInfo` never checked | Moderate | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` (5.3) | CWE-672 Operation on a Resource after Expiration |
| 3. Envelope `docType` not cross-checked | Moderate | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` (5.3) | CWE-843 Type Confusion |

These are a reporter's estimates, not an authoritative scoring. Issue 1 could rate higher in
deployments where an accepted credential gates access to personal data, since the
confidentiality impact is then inherited from the application rather than the library. Please
re-score as you see fit. You may also prefer to split these into three advisories; they are
filed together because they share a component and a release.

---

## Issue 1 — issuer trust-anchor validation is optional and off by default

**Summary.** `MdocCbor.verify()` defaults to `trusted_root_certs=None`. Under that default it
does not perform X.509 chain validation, so an mdoc signed by an unrelated, self-signed
issuer verifies successfully and its claim values are returned to the caller.

**Impact.** Complete bypass of issuer authenticity under the default configuration. Anyone
able to mint a credential can have it accepted as genuine by a default-configured verifier,
and the attacker-chosen claim values reach the relying party. The verification result is
positive and no warning is emitted, so a calling application has no signal that issuer
authentication did not occur.

**The mechanism exists and is correct — the default is the problem.** Supplying
`trusted_root_certs` with the legitimate anchor causes the same document to be rejected
(verified). Two properties make the default hazardous in practice:

- The safe path is opt-*in*. A caller invoking `verify()` without reading the signature of an
  optional parameter receives no issuer authentication at all.
- The parameter expects `cryptography.x509.Certificate` objects while the credential carries
  DER bytes, so the intuitive argument is the wrong type — a misuse that returns the caller
  to the unsafe path silently.

**Suggested remediation.** Fail closed when no trust anchors are supplied: raise rather than
warn, or require anchors at construction. For reference, `@auth0/mdl` requires
`issuersRootCertificates` in its `Verifier` constructor and makes chain validation opt-*out*.
Changing the default is a breaking change for callers relying on the permissive behaviour;
breaking loudly is preferable to failing silently, but the release judgement is yours.

## Issue 2 — MSO `validityInfo` is never checked

**Summary.** An mdoc whose MSO `validityInfo.validUntil` lies in the past verifies
successfully. The only date logic on the verification path checks the DS **certificate**
validity inside `attest_public_key` (`mso/verifier.py`); the MSO's own `validityInfo` is not
consulted, and no parameter enables the check.

**Impact.** Expired credentials remain acceptable indefinitely, so expiry-based revocation
does not function for integrators who treat a successful verification result as sufficient.
Unlike issue 1 there is no opt-in that produces correct behaviour.

**Secondary observation.** While in this code: the issuer sets `validFrom = now` regardless of
the requested `issuance_date`, producing an incoherent validity window that still passes.

**Suggested remediation.** Enforce `validFrom <= now <= validUntil` during verification, with
configurable clock skew.

## Issue 3 — unsigned envelope `docType` is not compared with the signed MSO

**Summary.** `docType` appears both in the unsigned Document envelope and inside the signed
MSO. Setting the envelope copy to an unrelated value while leaving the signed MSO intact
still verifies successfully.

**Impact.** Credential-type confusion. A relying party reading the envelope `docType` — the
natural place to look when routing or type-checking a received credential — can be told it
holds a different credential type than the issuer attested. No claim values are forged, so
this is less severe than issue 1, but type confusion can misroute authorisation decisions.

**Normative basis.** The ISO/IEC 18013-5 §9.3 validation procedure lists as step 4: *"Verify
that the DocType in the MSO matches the relevant DocType in the Documents structure."* Your
own repository reproduces that numbered procedure verbatim in `docs/DIAGN-VALIDATE.md`, so
this is a conformance gap against a clause your documentation already quotes rather than a
matter of interpretation. `@auth0/mdl` 3.0.1 rejects the equivalent document, so the check is
implementable.

**Suggested remediation.** After verifying `issuerAuth`, compare the envelope `docType` with
the MSO `docType` and reject on mismatch — or expose only the signed value to callers.

---

## Reproduction

These findings come from a differential-testing study in which identical adversarial
documents are presented to several independent mdoc implementations and their accept/reject
decisions compared. Self-contained proofs of concept exist for each issue and can be shared
with you privately on request. They are deliberately not included in this report.

## Disclosure

Reported privately through GitHub private vulnerability reporting. The findings will be
described in an academic write-up of verifier behaviour; any public version will present
aggregate results and high-level descriptions, and will **not** include proof-of-concept code
or the implementation detail needed to exploit an unfixed release. I am glad to share the
relevant text with you in advance and to correct anything you consider inaccurate, and to
test a candidate fix against the same corpus before you release.

**Contact:** Aditya Rekhe — adityarekhe1030@gmail.com
