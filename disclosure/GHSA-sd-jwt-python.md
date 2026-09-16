# GHSA private vulnerability report — sd-jwt-python

**Status: PREPARED — NOT SUBMITTED.** Awaiting reporter approval.
Route: GitHub private vulnerability reporting on `openwallet-foundation-labs/sd-jwt-python`
(`private-vulnerability-reporting` → `{"enabled": true}`, re-verified 2026-09-17).

---

## Report title

`SDJWTVerifier` accepts unreferenced disclosures without a KB-JWT, and does not enforce `exp` / `nbf`

## Affected product

| Field | Value |
|---|---|
| Ecosystem | pip (PyPI) |
| Package | `sd-jwt` |
| Affected versions | `<= 0.10.4` (0.10.4 is the latest release, published 2024-02-16) |
| Patched versions | none at time of report |
| Tested against | 0.10.4 |

## Severity — reporter's assessment

| Issue | Severity | CVSS v3.1 (proposed) | CWE |
|---|---|---|---|
| 1. Unreferenced disclosures accepted (KB-absent) | Moderate | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` (5.3) | CWE-20 Improper Input Validation |
| 2. `exp` / `nbf` never enforced | Moderate | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` (5.3) | CWE-672 Operation on a Resource after Expiration |

Reporter's estimates, not authoritative scoring — please re-score as you judge appropriate.

**Neither issue permits attacker-chosen claim values to enter the verified payload.** I want
to be explicit about that, because it bounds the severity: see the note under issue 1. I
would ask that issue 1 in particular not be recorded as claim injection or forgery.

---

## Issue 1 — unreferenced disclosures are silently dropped when no KB-JWT is present

**Summary.** With no KB-JWT present, a disclosure whose digest is not referenced by any `_sd`
entry — whether added outright or produced by altering an existing disclosure — is silently
ignored, and the presentation still verifies. RFC 9901 §7.3 requires that the SD-JWT be
rejected in this case.

**Impact, stated precisely.** A content oracle in the test harness reads back the payload the
verifier returns to its caller, and confirms the attacker's value does **not** enter that
payload — the claim is simply absent. The consequence is therefore lenient parsing rather
than claim injection: it can cause downstream "missing claim" logic errors, and it conceals
tampering that a conforming verifier would surface. Severity is moderate on that basis.

**Mechanism.** Disclosures are keyed by hash when the mapping is built, and the payload is
reconstructed by looking up only `_sd`-referenced digests, so an unmatched disclosure is
never examined. Only duplicate hashes — and the KB-JWT `sd_hash` when a KB-JWT is present —
trigger rejection, which is why the behaviour is observable only in the KB-absent case.

**Triangulation.** Two independent implementations reject the same inputs: `@sd-jwt/core`
(*"Unreferenced disclosure(s) detected"*) and `@meeco/sd-jwt` (*"One or more Disclosures were
not referenced by digest"*). Among the three SD-JWT implementations tested, sd-jwt-python is
the outlier.

**Suggested remediation.** After building the hash map, assert that every presented disclosure
was consumed, and raise otherwise.

## Issue 2 — `exp` / `nbf` are never enforced

**Summary.** A credential whose issuer-signed JWT carries an `exp` in the past verifies
successfully. The source carries a literal `# TODO: Check exp/nbf/iat` on the verification
path, so the omission is already known to the project.

**Impact.** Expired credentials remain acceptable indefinitely, so revocation-by-expiry does
not function for integrators who treat a successful `SDJWTVerifier` result as sufficient.

**Why this is a missing check rather than an API limitation.** `exp` is computable from the
token alone — no caller-supplied value is required — so the library has everything needed to
make the decision. `@sd-jwt/core` rejects the same input.

**Suggested remediation.** Enforce `exp` and `nbf` during verification with configurable
clock skew. If you would prefer this tracked as a known open issue rather than a security
advisory, I am happy to follow your lead on how it is recorded; I would ask only that the
behaviour be documented for integrators in the interim.

---

## A note on framing

This is the reference implementation of the specification, and issue 2 is already marked as a
`TODO` in your source. Neither finding should read as a surprise. The value here is the
comparative measurement: the same adversarial inputs were presented to three independent
SD-JWT implementations, and these two cases are where this library's behaviour diverges from
the other two.

One methodological note that may be useful independently of these issues: when a KB-JWT is
present, the `sd_hash` check can mask a broken `_sd` digest path, so a test corpus containing
only KB-present presentations will not reveal issue 1. The KB-absent variants are what expose
it.

## Reproduction

Self-contained proofs of concept exist for both issues and can be shared with you privately
on request. They are deliberately not included in this report.

## Disclosure

Reported privately through GitHub private vulnerability reporting. The findings will be
described in an academic write-up of verifier behaviour; any public version will present
aggregate results and high-level descriptions, and will **not** include proof-of-concept code
or the implementation detail needed to exploit an unfixed release. I am glad to share the
relevant text with you in advance and to correct anything you consider inaccurate, and to
test a candidate fix against the same corpus before you release.

**Contact:** Aditya Rekhe — adityarekhe1030@gmail.com
