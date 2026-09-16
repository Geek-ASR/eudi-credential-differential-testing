# Coordinated Disclosure — draft reports

Five **genuine defects** (MISSED-CHECK or CLAIM-FORGERY) found by the differential
harness. Insecure defaults and capability gaps are listed separately at the end: they are
worth reporting as hardening feedback but are not defects in the same sense.

**Status: drafts — nothing has been sent yet.** Before contacting any maintainer:
re-verify against the latest release, confirm the PoC runs from a clean checkout, and
give a clear remediation suggestion. Report privately first (security policy / advisory),
allow an embargo (90 days is the norm), and only then publish.

---

## D-1 — pyMDOC-CBOR: no issuer trust-anchor validation by default (**highest severity**)

* **Component:** `pymdoccbor` 1.4.0 — `MdocCbor.verify()`
* **Class:** CLAIM-FORGERY (issuer authenticity bypass)
* **Summary:** `verify()` defaults to `trusted_root_certs=None` and then skips X.509
  chain validation entirely. An mdoc minted by an unrelated, self-signed issuer with
  arbitrary claims verifies as `True`, and its forged claims reach the relying party.
* **Impact:** complete bypass of issuer authenticity. Anyone can mint a PID/mDL that a
  default-configured verifier accepts.
* **PoC:** `poc_pymdoccbor_untrusted_issuer.py`
* **Mitigation exists:** passing `trusted_root_certs=[cryptography.x509.Certificate, ...]`
  correctly rejects it (verified). The issue is the **default**, plus that the parameter
  takes `Certificate` objects while the credential carries DER — an easy misuse.
* **Suggested fix:** make trust anchors mandatory (or fail closed when absent) as
  `@auth0/mdl` does — its `Verifier` constructor requires `issuersRootCertificates` and
  chain validation is opt-*out*. At minimum, raise rather than warn.

## D-2 — pyMDOC-CBOR: MSO `validityInfo` never checked

* **Component:** `pymdoccbor` 1.4.0
* **Class:** MISSED-CHECK (no opt-in available)
* **Summary:** an mdoc whose MSO `validityInfo.validUntil` is in the past verifies as
  `True`. Source review shows the only date logic in `mso/verifier.py` checks the **DS
  certificate** (`not_valid_before/after_utc`) inside `attest_public_key`; MSO
  `validityInfo` is never consulted and **no parameter enables it**.
* **Impact:** expired credentials are accepted indefinitely.
* **Repro:** harness case `mdoc/expired-validity` (validUntil `2021-01-01` → accepted).
  Extra signal: the issuer sets `validFrom = now` regardless of the requested
  `issuance_date`, producing an incoherent window that still passes.
* **Suggested fix:** enforce `validFrom <= now <= validUntil` during verification.
  `@auth0/mdl` reports this as `ISSUER_AUTH/MSO_VALIDITY_AT_VERIFICATION_TIME`.

## D-3 — sd-jwt-python: unreferenced disclosures silently dropped (no key binding)

* **Component:** `sd-jwt` (OpenWallet Foundation Python) 0.10.4
* **Class:** MISSED-CHECK
* **Summary:** when no KB-JWT is present, a disclosure whose digest is not referenced by
  `_sd` — whether injected outright or produced by tampering with a value — is silently
  ignored and the presentation still verifies. RFC 9901 §7.3 requires the SD-JWT to be
  **rejected**.
* **Why it is not forgery:** the content oracle confirms the attacker's value does **not**
  enter the verified payload (the claim is simply absent). Severity is therefore *medium*
  — lenient parsing that can cause downstream "missing claim" logic errors and masks
  tampering — **not** claim injection. Please do not report it as forgery.
* **Mechanism:** `sd_jwt/common.py::_create_hash_mappings` keys disclosures by hash, and
  the payload is rebuilt by looking up only `_sd`-referenced digests, so an unmatched
  disclosure is never examined. Only duplicate hashes, and the KB `sd_hash` when present,
  trigger rejection.
* **Triangulation:** two independent implementations reject these inputs —
  `@sd-jwt/core` ("Unreferenced disclosure(s) detected") and `@meeco/sd-jwt` ("One or
  more Disclosures were not referenced by digest"). sd-jwt-python is the outlier, 1 of 3.
* **PoC:** `poc_sdjwt_python_unmatched_disclosure.py`
* **Suggested fix:** after building the hash map, assert every presented disclosure was
  consumed; otherwise raise.

## D-4 — @meeco/sd-jwt: KB-JWT `typ` never validated

* **Component:** `@meeco/sd-jwt` 1.2.4
* **Class:** MISSED-CHECK
* **Summary:** `KB_JWT_TYPE_HEADER = 'kb+jwt'` is defined and exported in `constants.js`
  but never referenced in the verification path; `verifier.js` only invokes
  `opts.kb.verifier(keyBindingJWT, holderPublicKey)`. A KB-JWT with `typ: "jwt"` is
  accepted, where both other SD-JWT libraries reject it.
* **Impact:** weakens token-type confusion defences (RFC 9901 §8 / RFC 8725).
* **Suggested fix:** check the KB-JWT header `typ` equals `kb+jwt` before verifying.

## D-5 — @meeco/sd-jwt: unregistered `_sd_alg` accepted

* **Component:** `@meeco/sd-jwt` 1.2.4
* **Class:** MISSED-CHECK
* **Summary:** an SD-JWT re-signed with `_sd_alg: "sha-256-totally-made-up"` verifies;
  the library falls back to SHA-256 instead of rejecting an unregistered hash name.
  RFC 9901 §4.1.1 requires a registered algorithm. Both other libraries reject explicitly
  ("Invalid hash algorithm" / "Invalid _sd_alg: …").
* **Suggested fix:** validate `_sd_alg` against the IANA registry / an allow-list.

## D-6 — sd-jwt-python: `exp` / `nbf` never enforced

* **Component:** `sd-jwt` (OpenWallet Foundation Python) 0.10.4 — `SDJWTVerifier`
* **Class:** MISSED-CHECK
* **Summary:** a credential whose issuer-signed JWT carries `exp` 24 hours in the past
  verifies successfully. The source contains a literal **`# TODO: Check exp/nbf/iat`** at
  `sd_jwt/verifier.py:66`, so the omission is known to the maintainers.
* **Impact:** expired credentials remain acceptable indefinitely; revocation-by-expiry
  does not work for integrators who rely on the library's verification result.
* **Repro:** harness case `sdjwt/expired-credential`.
* **Note:** `exp` is computable from the token alone — no caller-supplied value is
  needed — so this is a genuine missing check rather than an API limitation.
  `@sd-jwt/core` rejects the same input.
* **Suggested fix:** enforce `exp`/`nbf` (with configurable skew) during verification.

## D-7 — @meeco/sd-jwt: KB-JWT `sd_hash` never validated

* **Component:** `@meeco/sd-jwt` 1.2.4
* **Class:** MISSED-CHECK
* **Summary:** the string `sd_hash` does not appear **anywhere** in the published dist
  (0 files). The library therefore never recomputes the KB-JWT's `sd_hash` over the
  SD-JWT+disclosures actually presented. Deleting a disclosure *after* the KB-JWT was
  signed still verifies.
* **Impact:** the key-binding proof does not bind the presented content, so a holder (or
  anyone who obtains a valid presentation) can alter which disclosures are shown while
  reusing the KB-JWT. Both other SD-JWT libraries reject this.
* **Repro:** harness case `sdjwt/drop-disclosure-after-kb`.
* **Suggested fix:** recompute `sd_hash` per RFC 9901 §8 and compare against the KB-JWT
  claim before accepting.

## D-8 — @meeco/sd-jwt: `exp` never enforced

* **Component:** `@meeco/sd-jwt` 1.2.4
* **Class:** MISSED-CHECK
* **Summary:** `exp` does not appear anywhere in the published dist (0 files); expired
  credentials verify. Same rationale and fix as D-6.

## D-9 / D-10 — pyMDOC-CBOR *and* @auth0/mdl: duplicate `digestID` accepted

* **Components:** `pymdoccbor` 1.4.0 (D-9) and `@auth0/mdl` 3.0.1 (D-10)
* **Class:** MISSED-CHECK (both)
* **Summary:** an mdoc in which the **same `IssuerSignedItem` appears twice** under one
  namespace verifies successfully in both libraries. Because the duplicate carries
  identical bytes, its MSO `valueDigest` still matches, so the digest check cannot catch
  it — only an explicit "each `digestID` is consumed at most once" check can.
  `@auth0/mdl` reports "11 in-scope checks passed" for such a document.
* **Impact:** medium. No attacker-controlled value is introduced (the payload still
  carries the legitimate claim), so this is **not** claim forgery. The risk lies in
  relying parties that count, enumerate, or index disclosed elements, and in the general
  principle that a verifier should reject structurally ambiguous documents.
* **Not a digest-check failure:** when the duplicate carries a *different* value
  (same `digestID`, altered `elementValue`), both libraries correctly reject it
  (`@auth0/mdl`: `DATA_INTEGRITY/ATTRIBUTE_DIGEST_MATCH`). The gap is specifically
  duplicate detection.
* **Cross-format note (useful for maintainers):** every SD-JWT library we tested enforces
  the analogous rule — presenting the same Disclosure twice is explicitly rejected
  ("Duplicate disclosure hash …"). The mdoc side has no equivalent check in either
  independent implementation.
* **Repro:** harness case `mdoc/duplicate-digest-id`.
* **Suggested fix:** track consumed `digestID`s per namespace during verification and
  reject a repeat, mirroring RFC 9901 §7.3's "a digest MUST match at most one disclosure".

## D-11 — pyMDOC-CBOR: unsigned envelope `docType` not checked against the signed MSO

* **Component:** `pymdoccbor` 1.4.0
* **Class:** MISSED-CHECK (credential-type confusion)
* **Summary:** `docType` appears twice — once in the **unsigned** Document envelope and
  once inside the **signed** MSO. Setting the envelope copy to an unrelated value
  (`org.attacker.fake.1`) while leaving the signed MSO intact still verifies successfully.
* **Impact:** a relying party that reads the envelope `docType` — the natural place to
  look when routing or type-checking a received credential — can be told it holds a
  different credential type than the issuer actually signed. No claim values are forged,
  so this is not CLAIM-FORGERY, but type confusion can misroute authorisation decisions.
* **Independent corroboration:** `@auth0/mdl` 3.0.1 rejects the identical document with
  *"The issuerAuth docType must be org.attacker.fake.1"*, i.e. it explicitly cross-checks
  the envelope against the signed MSO. The check is clearly implementable.
* **Repro:** harness case `mdoc/envelope-doctype-mismatch`.
* **Suggested fix:** after verifying `issuerAuth`, compare the envelope `docType` with the
  MSO `docType` and reject on mismatch (or ignore the envelope copy entirely and expose
  only the signed value to callers).
* **Honest caveat for the report:** we could not verify the exact ISO 18013-5 clause
  requiring this, as the standard is paywalled. The argument rests on the general
  principle that signed data outranks unsigned data, plus the corroborating
  implementation above.

---

## Not defects — hardening feedback (report separately, lower priority)

* **Insecure default:** `@sd-jwt/core` accepts a one-year-old KB-JWT unless
  `keyBindingMaxAgeSeconds` is set. The mechanism works when enabled; the default does
  not protect against replay.
* **Capability gaps:** `sd-jwt-python` offers no KB `iat` freshness parameter at all;
  `@meeco/sd-jwt` offers no expected-`aud`/`nonce` and no freshness parameters, delegating
  all key-binding semantics to the caller's callback. These are API-surface limitations
  rather than failed checks, but they push security-critical work onto integrators.
