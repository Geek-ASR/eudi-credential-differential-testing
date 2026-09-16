# sd-jwt 0.10.4 (sd-jwt-python) — unreferenced disclosures accepted, and `exp`/`nbf` not enforced

**Status: DRAFT — NOT SENT.**
Prepared 2026-09-16. Facts re-verified against PyPI and the repository on that date.

- **Covers:** internal refs D-3 (unreferenced disclosures), D-6 (`exp`/`nbf`).
- **Recipient / route:** `openwallet-foundation-labs/sd-jwt-python` has **GitHub private
  vulnerability reporting enabled** (`{"enabled": true}`) and no `SECURITY.md`. File through
  private vulnerability reporting on that repository. Fallback contact: Daniel Fett
  (`mail@danielfett.de`, PyPI author).
- **Still live:** PyPI latest is **0.10.4, published 2024-02-16** — the exact version
  tested, and unchanged for over two and a half years.
- **Tone note:** this is the reference implementation of the specification, and the second
  issue is already marked `TODO` in the source. Neither report should read as a surprise;
  the value here is the measurement against other implementations.

---

## Summary

Two verification steps required by RFC 9901 are not performed:

1. A disclosure whose digest is **not referenced** by any `_sd` entry is silently ignored
   rather than causing rejection, when no KB-JWT is present.
2. `exp` and `nbf` are never enforced — an expired credential verifies successfully.

Neither results in attacker-chosen claim values entering the verified payload. I want to be
precise about that, because it determines how severe these are: see the note under issue 1.

## Affected version

| | |
|---|---|
| Affected | `sd-jwt` 0.10.4 — latest on PyPI, published 2024-02-16 |
| Component | `SDJWTVerifier`; `sd_jwt/common.py`, `sd_jwt/verifier.py` |
| Tested against | 0.10.4, the current release |

## Issue 1 — unreferenced disclosures are silently dropped

When no KB-JWT is present, a disclosure whose digest is not referenced by `_sd` — whether
injected outright, or produced by tampering with an existing disclosure's value — is
silently ignored, and the presentation still verifies. RFC 9901 §7.3 requires the SD-JWT to
be **rejected** in this case.

**This is not claim forgery, and I would ask that it not be recorded as such.** A content
oracle in the test harness reads back the payload the verifier hands the caller, and it
confirms the attacker's value does **not** enter the verified payload — the claim is simply
absent. The severity is therefore medium: lenient parsing that can cause downstream
"missing claim" logic errors, and that masks tampering which a stricter verifier would
surface. It is not claim injection.

**Mechanism:** `sd_jwt/common.py::_create_hash_mappings` keys disclosures by hash, and the
payload is rebuilt by looking up only `_sd`-referenced digests. An unmatched disclosure is
therefore never examined. Only duplicate hashes, and the KB `sd_hash` when a KB-JWT is
present, trigger rejection — which is why the issue is only observable in the KB-absent
case.

**Triangulation:** two independent implementations reject these same inputs —
`@sd-jwt/core` (*"Unreferenced disclosure(s) detected"*) and `@meeco/sd-jwt` (*"One or more
Disclosures were not referenced by digest"*). sd-jwt-python is the outlier, 1 of 3.

**Suggested fix:** after building the hash map, assert that every presented disclosure was
consumed, and raise otherwise.

A self-contained proof of concept is available and can be shared privately on request.

## Issue 2 — `exp` / `nbf` never enforced

A credential whose issuer-signed JWT carries an `exp` 24 hours in the past verifies
successfully. The source carries a literal `# TODO: Check exp/nbf/iat` at
`sd_jwt/verifier.py:66`, so this is already known to you — I am reporting it because it is
reachable from the library's public verification result, which integrators rely on.

**Impact:** expired credentials remain acceptable indefinitely, so revocation-by-expiry does
not work for anyone who treats a successful `SDJWTVerifier` result as sufficient.

**Why this is a missing check rather than an API limitation:** `exp` is computable from the
token alone. No caller-supplied value is needed, so the library has everything required to
make the decision itself. `@sd-jwt/core` rejects the same input.

**Reproduction:** harness case `sdjwt/expired-credential`.

**Suggested fix:** enforce `exp` and `nbf` during verification, with configurable skew, and
document whether callers are expected to perform the check themselves in the interim.

## Reproduction

These findings come from a differential-testing study of EUDI credential-format libraries,
in which the same adversarial presentations are given to several independent
implementations and their accept/reject decisions compared. The relevant cases are
`sdjwt/unmatched-disclosure` (issue 1) and `sdjwt/expired-credential` (issue 2). I can share
self-contained proofs of concept privately on request, ahead of any publication.

One methodological note that may be useful to you independently of these two issues: when a
KB-JWT is present, the `sd_hash` check can mask a broken `_sd` digest path, so a corpus that
only tests KB-present presentations will not reveal issue 1. The KB-absent variants are what
expose it.

## Disclosure intent

I would like to agree a timeline rather than impose one. My proposal, which I am happy to
adjust:

- A **90-day** coordinated-disclosure window from acknowledgement, the customary norm.
- Issue 2 is already tracked in your source as a `TODO`, so if you would prefer it treated
  as a known open issue rather than a security report, I am happy to follow your lead on how
  it is recorded — I would only ask that the behaviour be documented for integrators in the
  meantime.
- I am glad to test a candidate fix against the same corpus before release.

This work will be described in an academic paper on credential-format verifier behaviour.
Findings are reported to maintainers before publication, and I am glad to share the relevant
text with you in advance and to correct anything you consider inaccurate.

## Contact

Aditya Rekhe — adityarekhe1030@gmail.com
