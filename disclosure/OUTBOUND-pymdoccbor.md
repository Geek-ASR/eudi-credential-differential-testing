# pyMDOC-CBOR 1.4.0 — issuer trust anchors optional by default, and two missing verification steps

**Status: DRAFT — NOT SENT.**
Prepared 2026-09-16. Facts re-verified against PyPI and the repository on that date.

- **Covers:** internal refs D-1 (claim forgery), D-2 (MSO validity), D-11 (envelope docType).
- **Recipient / route:** `IdentityPython/pyMDOC-CBOR` has **GitHub private vulnerability
  reporting enabled** (`{"enabled": true}`) and no `SECURITY.md`. File the report through
  private vulnerability reporting on that repository. Fallback contact: Giuseppe De Marco
  (`demarcog83@gmail.com`, PyPI author; also `giuseppe.demarco@teamdigitale.governo.it` in
  the commit history).
- **Canonical repository confirmed:** `IdentityPython/pyMDOC-CBOR` is `fork=false`, has no
  parent, and carries the `1.4.0` tag. `peppelinux/pyMDOC-CBOR` and
  `eu-digital-identity-wallet/pyMDOC-CBOR` are both forks of it with no tags, so a report
  sent to either would reach the wrong tree.
- **Still live:** PyPI latest is **1.4.0 (released 2026-07-21)** — the exact version tested.

---

## Summary

Three issues in `MdocCbor.verify()`, one of which allows a credential minted by an entirely
unrelated issuer to verify successfully under the library's default configuration.

1. **Issuer trust-anchor validation is off by default** — a self-signed attacker-issued mdoc
   verifies as `True` and its claims reach the relying party.
2. **MSO `validityInfo` is never checked** — expired credentials verify indefinitely, and no
   parameter enables the check.
3. **The unsigned envelope `docType` is never compared with the signed MSO** — a relying
   party can be told it holds a different credential type than the issuer signed.

Issue 1 is the urgent one. Issues 2 and 3 are missing checks with no opt-in available.

## Affected version

| | |
|---|---|
| Affected | `pymdoccbor` 1.4.0 — latest on PyPI, released 2026-07-21 |
| Component | `MdocCbor.verify()`; `mso/verifier.py` |
| Tested against | 1.4.0, the current release |

## Issue 1 — issuer trust-anchor validation is optional, and off by default

`verify()` defaults to `trusted_root_certs=None`, and with that default it skips X.509
chain validation entirely. An mdoc minted by an unrelated, self-signed issuer carrying
arbitrary claims verifies as `True`.

**Impact:** a complete bypass of issuer authenticity. Anyone can mint a PID or mDL that a
default-configured verifier accepts, and the forged claims are returned to the caller. This
is claim forgery rather than lenient parsing — the attacker chooses the claim values and
they reach the relying party.

**A mitigation does exist**, which is why this is a default-configuration problem rather
than a missing capability: passing `trusted_root_certs=[cryptography.x509.Certificate, …]`
correctly rejects the document (verified). Two things make the default dangerous:

- The safe path is opt-*in*. A caller who simply calls `verify()` gets no issuer
  authentication at all, with no error and no warning that the check was skipped.
- The parameter takes `cryptography.x509.Certificate` objects while the credential itself
  carries DER bytes, so the natural thing to pass is the wrong type — an easy misuse that
  silently lands back on the unsafe path.

**Suggested fix:** fail closed when no trust anchors are supplied — raise rather than warn.
For comparison, `@auth0/mdl` requires `issuersRootCertificates` in its `Verifier`
constructor and makes chain validation opt-*out*, which is the safer shape.

A self-contained proof of concept is available and can be shared privately on request.

## Issue 2 — MSO `validityInfo` is never checked

An mdoc whose MSO `validityInfo.validUntil` lies in the past verifies as `True`.

Source review shows the only date logic in `mso/verifier.py` checks the **DS certificate**
(`not_valid_before_utc` / `not_valid_after_utc`) inside `attest_public_key`. The MSO's own
`validityInfo` is never consulted, and **no parameter enables it** — unlike issue 1, there
is no opt-in that makes this correct.

**Impact:** expired credentials remain acceptable indefinitely, so expiry-based revocation
does not work for anyone relying on the library's verification result.

**Reproduction:** an mdoc with `validUntil` set to `2021-01-01` is accepted. A secondary
signal worth checking while you are in this code: the issuer sets `validFrom = now`
regardless of the requested `issuance_date`, which produces an incoherent validity window
that still passes verification.

**Suggested fix:** enforce `validFrom <= now <= validUntil` during verification, with
configurable skew. `@auth0/mdl` reports this condition as
`ISSUER_AUTH/MSO_VALIDITY_AT_VERIFICATION_TIME`.

## Issue 3 — the unsigned envelope `docType` is never compared with the signed MSO

`docType` appears twice in a response: once in the **unsigned** Document envelope, and once
inside the **signed** MSO. Setting the envelope copy to an unrelated value
(`org.attacker.fake.1`) while leaving the signed MSO intact still verifies successfully.

**Impact:** credential-type confusion. A relying party that reads the envelope `docType` —
the natural place to look when routing or type-checking a received credential — can be told
it holds a different credential type than the issuer actually attested. No claim values are
forged, so this is less severe than issue 1, but type confusion can misroute authorisation
decisions.

**Normative basis:** the ISO/IEC 18013-5 §9.3 validation procedure lists as **step 4**
*"Verify that the DocType in the MSO matches the relevant DocType in the Documents
structure."* This is corroborated three ways, one of which is your own repository:
`docs/DIAGN-VALIDATE.md` in pyMDOC-CBOR reproduces the numbered procedure verbatim;
walt.id's verifier documentation independently enumerates the same steps; and `@owf/mdoc`
cites "18013-5 9.3.1 step 4" at the equivalent check. So this is a conformance failure
against a clause your own documentation already quotes, not a judgement call.

**Independent corroboration:** `@auth0/mdl` 3.0.1 rejects the identical document with
*"The issuerAuth docType must be org.attacker.fake.1"*, so the check is clearly
implementable.

**Suggested fix:** after verifying `issuerAuth`, compare the envelope `docType` with the MSO
`docType` and reject on mismatch — or ignore the envelope copy entirely and expose only the
signed value to callers.

## Reproduction

These findings come from a differential-testing study of EUDI credential-format libraries,
in which the same adversarial documents are presented to several independent
implementations and their accept/reject decisions compared. The relevant cases are
`mdoc/untrusted-issuer/default` (issue 1, the default configuration — the paired
`mdoc/untrusted-issuer/anchored` case confirms that supplying trust anchors correctly
rejects the same document), `mdoc/expired-validity` (issue 2) and
`mdoc/envelope-doctype-mismatch` (issue 3). I can share self-contained proofs of concept
privately on request, ahead of any publication.

## Disclosure intent

I would like to agree a timeline rather than impose one. My proposal, which I am happy to
adjust:

- A **90-day** coordinated-disclosure window from acknowledgement, which is the customary
  norm and appropriate here because these fixes need to be written, not merely published.
- I am glad to review or test a candidate fix against the same corpus before you release,
  at no cost to you, and to re-run the full case set afterwards to confirm the behaviour.
- If issue 1 is fixed by changing the default, that is a breaking change for callers who
  currently rely on the permissive default. I would rather that break loudly than continue
  silently, but the release-engineering judgement is yours.

This work will be described in an academic paper on credential-format verifier behaviour.
Findings are reported to maintainers before publication, and I am glad to share the relevant
text with you in advance and to correct anything you consider inaccurate.

## Contact

Aditya Rekhe — adityarekhe1030@gmail.com
