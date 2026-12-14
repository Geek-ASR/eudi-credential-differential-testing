# Coordinated Disclosure — draft reports

**Twelve genuine defects** (MISSED-CHECK or CLAIM-FORGERY) across **five libraries**,
found by the differential harness. IDs count **(library, defect) pairs**, so one shared
defect appearing in several implementations carries several IDs.

Two of the twelve are **CLAIM-FORGERY** — attacker-controlled values verified and
delivered to the relying party: D-1 (pyMDOC-CBOR, untrusted issuer) and D-15 (isomdl,
no value-digest binding in the released crate).

> **WITHDRAWN 2026-09-16 — D-9, D-10, D-12, D-14 (duplicate `digestID`).** These were
> reported as defects on the basis of a clause we never verified. ISO 18013-5's §9.3
> validation procedure has five steps and imposes **no uniqueness requirement** on
> presented items; a byte-identical duplicate *satisfies* step 3, because its digest does
> equal the corresponding MSO digest. Accepting it therefore appears to be **conformant**,
> and these four are not library defects. They are reclassified as a **specification gap**
> and reported to the standards body rather than to maintainers — see the section below.
> IDs are retired in place, not renumbered, so existing cross-references stay valid.
> **`@auth0/mdl` consequently has no defects at all** in this study. Insecure defaults and capability gaps are listed separately at
the end: they are worth reporting as hardening feedback but are not defects in the same
sense.

**Status as of 2026-12-15 — five reports delivered on 2026-09-17; eight of twelve defects fixed
in released versions; the specification-gap report still unsent.**

| Report | Route | Delivered | Fix status (re-tested 2026-12-15) | Embargo |
|---|---|---|---|---|
| pyMDOC-CBOR (D-1, D-2, D-11) | `GHSA-727q-666m-px67` | 2026-09-17 | **FIXED in 1.5.0** (2026-12-01) | **Over** — advisory published 2026-12-14 |
| `@meeco/sd-jwt` (D-4, D-5, D-7, D-8) | `security@meeco.me` | 2026-09-17, acknowledged the same day | **FIXED in 1.3.0** (2026-09-29), still fixed in 1.3.2 | 2026-12-16 (90d from ack); fixes already described in the public changelog |
| `@owf/mdoc` (D-13) | `support@openwallet.foundation` (`security@` bounced) | 2026-09-17 | **FIXED in 0.8.0** (2026-09-16, the day before the report); see the correction under D-13 | 2026-12-16 (90d from sending; no ack on file) |
| sd-jwt-python (D-3, D-6) | `GHSA-p48h-6ffm-w9jx` | 2026-09-17 | **NOT FIXED** — 0.10.4 is still the latest; advisory still `triage`, no activity since filing | 2026-12-16 (90d from filing; no ack) |
| isomdl (D-15, D-16) | `simon.bihel@spruceid.com` | 2026-09-17 | **NOT FIXED** — 0.2.0 is still the latest release; repaired on `main` only | **Expired 2026-10-17** |
| Specification gap (§9.3) | EC VDP email + OpenID HAIP issue | **not sent** — needs PGP, naming consent, IPR signature | — | — |

**The full write-up can go public from 2026-12-16, 04:00 IST**, when the last window closes
(`sd-jwt-python`, filed 2026-09-17 03:57 IST, plus 90 days). **The harness stays private** until
the four unfixed defects are fixed: the `sd-jwt-python` report promised that no public version
would include the detail needed to exploit an unfixed release.
This replaces the earlier "late December 2026" estimate, which assumed Meeco would
acknowledge on 2026-09-22; they acknowledged on 2026-09-17. A reduced Version 1, with no
per-library findings, has been public since 2026-09-22 (doi:10.5281/zenodo.22884803).

**Follow-ups:**
- **OpenWallet Foundation:** our report says 0.8.0 is affected. That is wrong for real
  presentations, and the report promised a correction if so (see D-13). **Sent 2026-12-15** to
  `support@`: `OUTBOUND-owf-mdoc-correction-email.txt`. Their published `security@` address does
  not exist; the identity-common-ts policy also accepts GitHub private reports.
- **sd-jwt-python:** no response on record. Notice that the paper will name D-3 and D-6
  **sent 2026-12-15** to the PyPI author: `OUTBOUND-sd-jwt-python-notice-email.txt`. It has not
  been posted on the advisory itself, which GitHub's API does not allow.
- **pyMDOC-CBOR:** the published advisory lists affected versions `<= 1.4.0` but leaves the
  patched version blank; it should say 1.5.0. No CVE assigned yet. Our advisory text also
  said "no warning is emitted" for D-1; 1.4.0 does log one.
- **Meeco:** no public advisory or CVE found.

Re-test scripts and output: `retest-2026-12-15/`.

Before contacting any remaining maintainer: re-verify against the latest release, confirm
the PoC runs from a clean checkout, and give a clear remediation suggestion. Report
privately first (security policy / advisory), allow an embargo (90 days is the norm), and
only then publish. One vendor already shipped a release mid-study, so re-verification is
not a formality.

---

## D-1 — pyMDOC-CBOR: no issuer trust-anchor validation by default (**highest severity**)

> **FIXED in `pymdoccbor` 1.5.0 (2026-12-01), re-tested 2026-12-15.** Calling `verify()` without
> trust anchors now fails; skipping the check needs an explicit `allow_untrusted_issuer=True`.
> *Correction:* 1.4.0 does log "Certificate chain validation skipped" in this case, so the
> failure is not entirely silent, though the verdict is still positive.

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

> **FIXED in `pymdoccbor` 1.5.0 (2026-12-01), re-tested 2026-12-15.** Rejects with "MSO expired".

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

> **NOT FIXED as of 2026-12-15.** 0.10.4 is still the latest release.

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

> **FIXED in `@meeco/sd-jwt` 1.3.0 (2026-09-29), re-tested 2026-12-15 on 1.3.0, 1.3.1 and 1.3.2.**
> Rejects with "expected typ 'kb+jwt'".

* **Component:** `@meeco/sd-jwt` 1.2.4
* **Class:** MISSED-CHECK
* **Summary:** `KB_JWT_TYPE_HEADER = 'kb+jwt'` is defined and exported in `constants.js`
  but never referenced in the verification path; `verifier.js` only invokes
  `opts.kb.verifier(keyBindingJWT, holderPublicKey)`. A KB-JWT with `typ: "jwt"` is
  accepted, where both other SD-JWT libraries reject it.
* **Impact:** weakens token-type confusion defences (RFC 9901 §8 / RFC 8725).
* **Suggested fix:** check the KB-JWT header `typ` equals `kb+jwt` before verifying.

## D-5 — @meeco/sd-jwt: unregistered `_sd_alg` accepted

> **FIXED in `@meeco/sd-jwt` 1.3.0 (2026-09-29), re-tested 2026-12-15 on 1.3.0, 1.3.1 and 1.3.2.**
> Rejects with "Unsupported _sd_alg". The harness adapter labels this `error` because it does
> not recognise the new message; it is a genuine rejection.

* **Component:** `@meeco/sd-jwt` 1.2.4
* **Class:** MISSED-CHECK
* **Summary:** an SD-JWT re-signed with `_sd_alg: "sha-256-totally-made-up"` verifies;
  the library falls back to SHA-256 instead of rejecting an unregistered hash name.
  RFC 9901 §4.1.1 requires a registered algorithm. Both other libraries reject explicitly
  ("Invalid hash algorithm" / "Invalid _sd_alg: …").
* **Suggested fix:** validate `_sd_alg` against the IANA registry / an allow-list.

## D-6 — sd-jwt-python: `exp` / `nbf` never enforced

> **NOT FIXED as of 2026-12-15.** 0.10.4 is still the latest release.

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

> **FIXED in `@meeco/sd-jwt` 1.3.0 (2026-09-29), re-tested 2026-12-15 on 1.3.0, 1.3.1 and 1.3.2.**
> Rejects with "sd_hash does not match the presented SD-JWT".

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

> **FIXED in `@meeco/sd-jwt` 1.3.0 (2026-09-29), re-tested 2026-12-15 on 1.3.0, 1.3.1 and 1.3.2.**
> Rejects with "SD-JWT expired".

* **Component:** `@meeco/sd-jwt` 1.2.4
* **Class:** MISSED-CHECK
* **Summary:** `exp` does not appear anywhere in the published dist (0 files); expired
  credentials verify. Same rationale and fix as D-6.

## ~~D-9 / D-10 / D-12 / D-14~~ — WITHDRAWN as defects; reclassified as a SPECIFICATION GAP

> **Do not send this as a vulnerability report.** The analysis below stands as a finding
> about ISO/IEC 18013-5 itself, and belongs to the standards body (ISO/IEC JTC1/SC17/WG10)
> and to profile authors (eIDAS ARF, OpenID HAIP) — not to library maintainers, who are
> behaving conformantly. The measurement is unchanged; only its interpretation is.
>
> **Why withdrawn.** The §9.3 validation procedure enumerates five steps — validate the DS
> certificate; verify the IssuerAuth signature; recompute each returned item's digest and
> check equality against the MSO; verify the MSO `DocType` matches the `Documents`
> structure; validate `ValidityInfo`. None imposes uniqueness on presented items, and a
> byte-identical duplicate satisfies step 3. Three independent sources that enumerate the
> procedure agree: pyMDOC-CBOR's `docs/DIAGN-VALIDATE.md` (quotes the standard verbatim),
> walt.id's verifier documentation (8 steps), and UIDAI's Aadhaar mdoc specification —
> none mentions duplicates. Our original justification cited RFC 9901 §7.3, which governs
> a *different format*.
>
> **The finding that survives, and is stronger.** RFC 9901 §7.3 states that a digest "MUST
> match at most one disclosure", and **all three** SD-JWT libraries enforce it. ISO
> 18013-5 states no equivalent, and **as measured no mdoc implementation enforced it —
> across three independent lineages** (pyMDOC-CBOR; the `@auth0/mdl`→`@owf/mdoc` line;
> SpruceID's Rust `isomdl`), in three languages, by three teams.
>
> **Dated 2026-09-16.** `@owf/mdoc` 0.8.0, published during the study, rejects the
> byte-identical duplicate (`DATA_INTEGRITY: Namespace … must not include multiple elements
> with the same element identifier`) where 0.7.0 accepted it — verified against the released
> bundle with a valid-baseline control. One lineage therefore enforces it in its current
> release. The check was added **voluntarily**, ISO still mandating nothing, which supports
> rather than undermines the recommendation below: implementers are closing the gap
> unilaterally, in different ways, which is the fragmentation a normative statement
> prevents. Note the fix keys on `elementIdentifier`, not `digestID`. Uniform behaviour tracking the
> specification, not the codebase, is what distinguishes a specification gap from a
> coding slip. The CDDL corroborates the mechanism: `DigestIDs = { + DigestID => Digest }`
> is a map on the MSO side, so uniqueness holds there structurally, while the presented
> side is an array, permitting repeats precisely where verification must decide.
>
> **Recommendation to SC17/WG10:** state a uniqueness requirement for presented
> `IssuerSignedItem`s as explicitly as RFC 9901 §7.3 does for disclosures.

### Retained for the record — original measurement (interpretation superseded above)

* **Components:** `pymdoccbor` 1.4.0 (D-9), `@auth0/mdl` 3.0.1 (D-10),
  **`@owf/mdoc` 0.7.0 (D-12)**, and **`isomdl` 0.2.0 (D-14)** — SpruceID's Rust
  implementation, a genuinely independent third lineage.
* **Class:** MISSED-CHECK (all four)
* **Summary:** an mdoc in which the **same `IssuerSignedItem` appears twice** under one
  namespace verifies successfully in every implementation tested. Because the duplicate
  carries identical bytes, its MSO `valueDigest` still matches, so the digest check cannot
  catch it — only an explicit "each `digestID` is consumed at most once" check can.
  `@auth0/mdl` reports "11 in-scope checks passed" for such a document.
* **Third-lineage confirmation (the decisive datum):** `isomdl` accepts the duplicate at
  **both** revisions tested — including a pinned `main` commit (`fcb49d15`) that is
  otherwise strict, correctly rejecting forged values, injected elements, conflicting
  `digestID`s and expired MSOs. Its `verify_value_digests` iterates the presented items
  and looks each up with `expected_digests.get(&digest_id)`, keeping **no record of which
  `digestID`s have been consumed**; `IssuerNamespaces` is a `NonEmptyVec`, which permits
  repeats structurally. Because `@owf/mdoc` descends from `@auth0/mdl`, isomdl is what
  raises this from two independent lineages to **three**.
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
  ("Duplicate disclosure hash …"). No mdoc implementation we tested **had** an equivalent
  check, across three independent lineages — true as measured. **Dated 2026-09-16:**
  `@owf/mdoc` 0.8.0 has since added one, keyed on `elementIdentifier`, so this note no
  longer describes that lineage's current release.
* **Where to report this (important):** `auth0-lab/mdl` is **archived and deprecated** —
  its README directs users to `openwallet-foundation-labs/mdoc-ts` (npm `@owf/mdoc`).
  D-10 therefore has no upstream fix path and should be reported to the successor, under
  the OpenWallet Foundation policy (GitHub draft advisory; ack ≤2 business days; embargo
  ≤90 days; GitHub is the CNA, so this route can yield a CVE).
* **Status in the successor (measured 2026-09-16, not inferred):** `@owf/mdoc` 0.7.0
  **accepts** the duplicate — the defect survived in the maintained successor's release as
  of that measurement. It was **fixed in the then-unreleased `0.8.0-alpha`**, which rejects
  with "Namespace … must not include multiple elements with the same element identifier".
  Note the fix keys on `elementIdentifier`, not `digestID`.
  **Update, same day:** `@owf/mdoc` **0.8.0 was published 2026-09-16** and carries that fix
  into the released artifact. Re-verified against the published bundle: it rejects with
  `DATA_INTEGRITY: Namespace … must not include multiple elements with the same element
  identifier` while accepting a valid-baseline control, so `elementIdentifier` uniqueness
  is now enforced in one released implementation.
  *Methodological caveat we record against ourselves:* reading the project's `main`
  branch suggested the defect was already fixed. It is not — those changes sit beside 20
  unreleased `.changeset` files. Only running the corpus against the published artifact
  established the true status.
* **Repro:** harness case `mdoc/duplicate-digest-id`.
* **Suggested hardening (NOT a vulnerability fix):** tracking consumed `digestID`s per
  namespace and rejecting a repeat is defensible defence-in-depth, mirroring RFC 9901
  §7.3. But since ISO mandates no such check, a library that omits it is conformant, and
  this should be offered as hardening feedback rather than filed as a security issue.
* **Construct-validity note we record against ourselves:** the operator appends the *same*
  item, so it duplicates `digestID` **and** `elementIdentifier` at once and cannot say
  which invariant a library enforces. A pure `digestID`-only duplicate that still passes
  digest binding is impossible by construction — matching the MSO digest requires
  identical bytes, which repeats the identifier too. The complementary case
  (`duplicate_element_identifier`, two digest-valid items sharing an identifier under
  distinct `digestID`s) separates them. **Measured: all four implementations accept that
  too**, and each that returns a payload surfaces the *second* value ("Mallory", not the
  legitimate "Alice") — resolution is last-wins. So at the time of measurement neither
  invariant was enforced anywhere in the released ecosystem, which broadens the
  specification gap rather than narrowing it. **Superseded in part 2026-09-16:**
  `@owf/mdoc` 0.8.0, published that day, rejects this case on the issuer-signed path, so
  `elementIdentifier` uniqueness is now enforced in one released implementation.
  `digestID` uniqueness remains unenforced everywhere.

## D-11 / D-13 — pyMDOC-CBOR *and* @owf/mdoc: unsigned envelope `docType` not checked

> **D-11 FIXED in `pymdoccbor` 1.5.0 (2026-12-01). D-13 FIXED in `@owf/mdoc` 0.8.0
> (2026-09-16).** Both re-tested 2026-12-15.
>
> **Correction, 2026-12-15 — D-13 did not survive its own fix.** The "survives" conclusion
> further down, and our report to the OpenWallet Foundation, rest on `IssuerSigned.verify()`.
> That function is never given the envelope `docType`, so no version could compare it there.
> On `DeviceResponse.verify()`, which does receive it, with a device signature that is valid
> over the fake `docType`:
>
> | Case | 0.7.0 | 0.8.0 | 0.11.0 |
> |---|---|---|---|
> | Valid device-signed response (control) | accept | accept | accept |
> | Fake envelope `docType`, valid device signature | **accept** | reject | reject |
> | Valid response, wrong device key (control) | reject | reject | reject |
>
> The check also still runs when device authentication fails, provided the caller collects
> results through `onCheck`, so "gated behind device authentication" was overstated too.
> **D-13 stands as a defect of 0.7.0 and the frozen scores do not change.** `isomdl` was
> excluded from this case because its `IssuerSigned` carries no envelope `docType`; that
> reasoning applied equally to the function we were calling here.

* **Components:** `pymdoccbor` 1.4.0 (D-11) and `@owf/mdoc` 0.7.0 (D-13)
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
* **Also affected — the successor (measured 2026-09-16):** `@owf/mdoc` 0.7.0 **accepts**
  this document. Of the four mdoc implementations tested, only the *archived*
  `@auth0/mdl` rejects it: the deprecated library is stricter here than its maintained
  replacement. (`isomdl` is not counted either way — its `IssuerSigned` carries no
  envelope `docType` at all, so the comparison is structurally unrepresentable at that
  layer rather than skipped.) The successor's `0.8.0-alpha` does add the check
  ("The docType of the document must match the docType of the mobile security object",
  citing ISO 18013-5 **9.3.1 step 4**), but it sits in `DeviceResponse.verify()` *after*
  an unguarded `document.deviceSigned.deviceAuth.verify(...)`, and
  `DeviceResponse.decode()` rejects an issuer-signed artifact outright
  ("Error decoding DeviceSigned: Expected map, received undefined"). So for credentials
  presented without device authentication the check is unreachable in both versions —
  verified by probing the API, not assumed from source.
* **~~D-13 SURVIVES ITS OWN FIX~~ — WRONG, superseded 2026-12-15 by the correction above;
  kept for the record. Original text, 2026-09-16:** `@owf/mdoc`
  **0.8.0 was published on 2026-09-16** and ships the docType check, yet **still accepts**
  this document. Confirmed two independent ways. *Behaviourally:* 0.7.0 and 0.8.0 both
  accept the mismatch while both accept a valid-baseline control, so neither configuration
  is degenerate and the acceptance is attributable to the defect, not the rig.
  *Structurally, in the published bundle:* the check is at `dist/index.mjs:3573-3578`
  inside `DeviceResponse.verify()`, preceded at line 3558 by
  `await document.deviceSigned.deviceAuth.verify(...)`; `IssuerSigned.verify()`
  (lines 2751-2816) contains **zero** occurrences of `docType`; and the separate
  comparison at line 3622 is inside the static `DeviceResponse.createDocument()`
  construction helper, comparing against a `docRequest` rather than the envelope, so it
  affords a verifier no protection. The check is categorised `ISSUER_AUTH` yet gated
  behind device authentication, which suggests misplacement rather than intended scope.
  **Live report:** `OUTBOUND-owf-mdoc.md`, addressed to `security@openwallet.foundation`
  per that repository's mandated policy.
* **This also resolves our earlier caveat:** the alpha's own comment cites ISO 18013-5
  9.3.1 step 4 for this requirement, giving a clause reference we could not obtain
  directly because the standard is paywalled.
* **Repro:** harness case `mdoc/envelope-doctype-mismatch`.
* **Suggested fix:** after verifying `issuerAuth`, compare the envelope `docType` with the
  MSO `docType` and reject on mismatch (or ignore the envelope copy entirely and expose
  only the signed value to callers).
* **Normative basis — caveat now resolved.** An earlier draft of this report said the
  exact ISO clause could not be verified because the standard is paywalled. It has since
  been established from sources that quote the standard's own text: the ISO 18013-5 §9.3
  validation procedure lists, as **step 4**, *"Verify that the DocType in the MSO matches
  the relevant DocType in the Documents structure."* This is corroborated three ways —
  pyMDOC-CBOR's own `docs/DIAGN-VALIDATE.md` reproduces the numbered procedure verbatim;
  walt.id's verifier documentation independently enumerates the same steps including
  "Verify the `doc_type`"; and `@owf/mdoc`'s code — unreleased when first read, shipped in
  0.8.0 on 2026-09-16 — cites "18013-5 9.3.1 step 4" at the exact check. The requirement is therefore normative, not an inference from
  "signed data outranks unsigned data" — which strengthens this report from a judgement
  call to a conformance failure.

## D-15 — isomdl: released crate performs no value-digest binding (**CLAIM-FORGERY**)

> **NOT FIXED in any release as of 2026-12-15.** crates.io still serves 0.2.0 as the latest.

* **Component:** `isomdl` 0.2.0 — the latest version on crates.io (2025-10-09; 0.1.0 dates from 2022-03-29)
* **Class:** CLAIM-FORGERY (data-element authenticity bypass)
* **Summary:** `issuer_authentication()` in the released crate verifies **only** the
  COSE_Sign1 signature over the MSO. It never recomputes the digest of a disclosed
  `IssuerSignedItem` against the MSO's `valueDigests`, so a holder can alter element
  values, or add entirely new elements, while reusing the genuine issuer signature.
* **Impact — measured with a content oracle, not inferred:** the forged values reach the
  relying party. Verification returns `Ok` and the caller reads back an **injected**
  element absent from the MSO (`is_admin: true`, `digestID` 99), and, for a duplicated
  item carrying a conflicting value, the attacker's copy (`given_name: "FORGED"`). An
  altered element value is likewise accepted and surfaced (`age_over_18: "FORGED"` — an
  age-assertion flipped from a boolean to attacker text, which a relying party gating on
  age would consume). This is claim forgery, not lenient parsing.
* **Evidence, from five independent angles:** `verify_value_digests` does not exist at tag
  `isomdl/v0.2.0` (`authentication/mdoc.rs` is 97 lines there vs 493 on `main`);
  `issuer_authentication` returns `Result<(), Error>` rather than `Result<Mso, Error>`;
  the 0.2.0 `Error` enum has no digest-mismatch variant; `reader.rs`,
  `presentation/mod.rs`, `device.rs`, `mso.rs` and `authentication/mod.rs` contain zero
  occurrences of `value_digests.get` / `digest_algorithm.digest`; and the behaviour above.
* **Already fixed upstream, but UNRELEASED:** commit `3b31f1b` ("Fix digest verification",
  #132, 2026-07-14) adds `verify_value_digests` (+241 lines). Verified: a build pinned to
  `fcb49d15` correctly rejects the same inputs with *"digest mismatch for element
  \"age_over_18\""* and *"MSO has no digest for digestID DigestId(99)"*. **The fix has
  never been published to crates.io** — anyone running `cargo add isomdl` today gets the
  vulnerable code, nine months after the release.
* **Repro:** harness cases `mdoc/forge-data-element`, `mdoc/inject-element`.
* **Suggested fix:** cut a release. This needs no new code, only publication.
* **Re-verified 2026-09-16 (pre-disclosure check mandated by the header above):**
  crates.io still serves **0.2.0 (2025-10-09) as the latest version, not yanked**,
  4,846 all-time downloads; #132 and #133 both merged 2026-07-14 by `sbihel`, who is also
  a crates.io owner; no release or tag since `isomdl/v0.2.0`. **No advisory exists** —
  `crates/isomdl` is absent from all 924 advisory-db crate directories (positive control:
  `openssl` present) and OSV returns no match, so `cargo audit` cannot warn anyone.
  **No *published* reporting channel:** no repo `SECURITY.md`, no `spruceid/.github`
  org policy, no `security.txt` (404), and GitHub private vulnerability reporting is
  disabled (`{"enabled": false}`). **But unpublished is not unreachable** —
  `simon.bihel@spruceid.com` is `sbihel`'s own author address in this repository's public
  commit history, so the report goes out **privately by email**, with a public issue held
  in reserve as escalation. The defect is in any case already public in the #132 diff.
  Ready-to-send report drafted at `OUTBOUND-isomdl.md`; nobody has ever opened a release
  request on the repo.

## D-16 — isomdl: released crate never checks MSO `validityInfo`

> **NOT FIXED in any release as of 2026-12-15.** crates.io still serves 0.2.0 as the latest.

* **Component:** `isomdl` 0.2.0
* **Class:** MISSED-CHECK
* **Summary:** an mdoc whose MSO `validityInfo.validUntil` is in the past (2021) verifies
  successfully; the released crate has no `check_mso_validity` and no validity-window
  logic on the issuer-authentication path.
* **Also fixed only in unreleased code:** commit `fcb49d15` ("Fix MSO validity period
  verification", #133) adds `check_mso_validity`; pinned to that commit the same input is
  rejected with *"MSO is expired"*. Same remediation as D-15: publish a release.
* **Repro:** harness case `mdoc/expired-validity`.
* **Note:** this is the same defect class as D-2 (pyMDOC-CBOR), now in a second lineage.

---

## Not defects — hardening feedback (report separately, lower priority)

* **Insecure default:** `@sd-jwt/core` accepts a one-year-old KB-JWT unless
  `keyBindingMaxAgeSeconds` is set. The mechanism works when enabled; the default does
  not protect against replay.
* **Capability gaps:** `sd-jwt-python` offers no KB `iat` freshness parameter at all;
  `@meeco/sd-jwt` offers no expected-`aud`/`nonce` and no freshness parameters, delegating
  all key-binding semantics to the caller's callback. These are API-surface limitations
  rather than failed checks, but they push security-critical work onto integrators.
