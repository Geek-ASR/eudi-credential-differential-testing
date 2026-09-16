# @meeco/sd-jwt 1.2.4 — key-binding proof does not bind presented content, plus three missing checks

**Status: SENT 2026-09-17.**
Prepared 2026-09-16. Facts re-verified against npm and the repository on that date, and
again on 2026-09-17 immediately before sending — `@meeco/sd-jwt` 1.2.4 still latest,
published 2026-08-24.

> **Delivery log.** **2026-09-17: sent** by the reporter to `security@meeco.me`, the address
> the repository's `SECURITY.md` mandates, with the subject line recorded in
> `OUTBOUND-meeco-sd-jwt-email.txt`. Covers D-7 (`sd_hash`), D-4 (KB `typ`), D-5
> (`_sd_alg`), D-8 (`exp`).
>
> **Acknowledgement due 2026-09-22.** Their policy promises a response within 3 business
> days and commits to explaining a decline. If nothing arrives by then, follow up on the
> same thread before considering any escalation.
>
> **Embargo: 90 days from acknowledgement.** Acknowledged on 2026-09-22, that expires
> **2026-12-21**. No public write-up of these four defects before then, and the paper's
> §7.2 must not be published ahead of that date.

- **Covers:** internal refs D-7 (`sd_hash`), D-4 (KB `typ`), D-5 (`_sd_alg`), D-8 (`exp`).
- **Recipient / route:** **email `security@meeco.me`.** The repository's `SECURITY.md`
  mandates this and explicitly states *"please report it privately rather than opening a
  public GitHub issue."* Do **not** use a GitHub issue, and do not use private vulnerability
  reporting even though it is enabled — follow the documented policy. The policy promises
  acknowledgement within 3 business days.
- **Still live:** npm `dist-tags.latest` is **1.2.4, published 2026-08-24** — the exact
  version tested. The `SECURITY.md` support table lists 1.2.x as supported.
- **Suggested subject:** `[SECURITY] @meeco/sd-jwt 1.2.4 — KB-JWT sd_hash not validated, plus three missing verification checks`

---

## Summary

Four verification steps required by RFC 9901 are not performed by `@meeco/sd-jwt` 1.2.4.
The first is the significant one:

1. **The KB-JWT's `sd_hash` is never validated**, so the key-binding proof does not bind the
   content actually presented. A holder can alter which disclosures are shown while reusing
   a valid KB-JWT.
2. The KB-JWT header `typ` is never checked against `kb+jwt`.
3. An unregistered `_sd_alg` is accepted, silently falling back to SHA-256.
4. `exp` is never enforced, so expired credentials verify.

Issues 1 and 4 are both evidenced by the string in question being **entirely absent from the
published dist**, which makes them quick for you to confirm.

## Affected version

| | |
|---|---|
| Affected | `@meeco/sd-jwt` 1.2.4 — latest on npm, published 2026-08-24 |
| Component | `verifier.js`, `constants.js` |
| Tested against | 1.2.4, the current release |

## Issue 1 — KB-JWT `sd_hash` is never validated

The string `sd_hash` does not appear **anywhere** in the published dist — 0 files. The
library therefore never recomputes the KB-JWT's `sd_hash` over the SD-JWT and disclosures
actually presented, and never compares it against the value inside the signed KB-JWT.

**Observed:** deleting a disclosure *after* the KB-JWT was signed still verifies
successfully.

**Impact:** this is the significant one, because it defeats the purpose of key binding. The
KB-JWT is supposed to bind the proof of possession to the exact content being presented. If
`sd_hash` is unchecked, a holder — or anyone who obtains a valid presentation — can change
which disclosures are shown while reusing the KB-JWT, and the verifier cannot tell. The
signature still verifies; only the binding between proof and content is missing.

**Both other SD-JWT implementations tested reject this.**

**Suggested fix:** recompute `sd_hash` per RFC 9901 §8 over the presented SD-JWT and
disclosures, and compare against the KB-JWT claim before accepting.

**Reproduction:** harness case `sdjwt/drop-disclosure-after-kb`.

## Issue 2 — KB-JWT `typ` is never validated

`KB_JWT_TYPE_HEADER = 'kb+jwt'` is defined and exported in `constants.js`, but it is never
referenced anywhere in the verification path. `verifier.js` only invokes
`opts.kb.verifier(keyBindingJWT, holderPublicKey)`, which checks the signature but not the
header type. A KB-JWT with `typ: "jwt"` is accepted.

**Impact:** weakens token-type confusion defences (RFC 9901 §8, RFC 8725). A token minted
for one purpose becomes usable where a key-binding token is expected.

**Both other SD-JWT implementations tested reject this.**

**Suggested fix:** check that the KB-JWT header `typ` equals `kb+jwt` before verifying. The
constant already exists — it simply is not consulted.

## Issue 3 — unregistered `_sd_alg` accepted

An SD-JWT re-signed with `_sd_alg: "sha-256-totally-made-up"` verifies. The library falls
back to SHA-256 rather than rejecting an unregistered hash name. RFC 9901 §4.1.1 requires a
registered algorithm.

**Impact:** an attacker-supplied algorithm identifier is tolerated. The immediate effect is
limited because the fallback happens to be a strong hash, but accepting unvalidated
algorithm names is the precondition for downgrade behaviour, and it means the verifier's
notion of which hash was used need not match the issuer's.

**Both other implementations reject explicitly** — *"Invalid hash algorithm"* and
*"Invalid _sd_alg: …"*.

**Suggested fix:** validate `_sd_alg` against the IANA registry, or an explicit allow-list,
and reject unknown values rather than defaulting.

## Issue 4 — `exp` never enforced

The string `exp` does not appear anywhere in the published dist — 0 files. Expired
credentials verify successfully.

**Impact:** expired credentials remain acceptable indefinitely, so revocation-by-expiry does
not work for integrators relying on the library's verification result.

**Suggested fix:** enforce `exp` (and `nbf`) during verification, with configurable skew.

## Reproduction

These findings come from a differential-testing study of EUDI credential-format libraries,
in which the same adversarial presentations are given to several independent
implementations and their accept/reject decisions compared. Issues 1–4 correspond to harness
cases `sdjwt/drop-disclosure-after-kb`, `sdjwt/kb-wrong-typ`, `sdjwt/sd-alg-unregistered`
and `sdjwt/expired-credential`. I can share self-contained proofs of concept privately on
request, ahead of any publication.

For issues 1 and 4 you may not need the PoCs at all: `grep -r sd_hash` and `grep -r exp`
over the published dist return nothing, which is the quickest confirmation available.

## Disclosure intent

I would like to agree a timeline rather than impose one. My proposal, which I am happy to
adjust:

- A **90-day** coordinated-disclosure window from acknowledgement, the customary norm, since
  these fixes need to be written rather than merely released.
- Issue 1 is the one I would prioritise. Issues 2 and 3 are small, well-localised changes.
- I am glad to test a candidate fix against the same corpus before you release, and to
  re-run the full case set afterwards to confirm the behaviour.

This work will be described in an academic paper on credential-format verifier behaviour.
Findings are reported to maintainers before publication, and I am glad to share the relevant
text with you in advance and to correct anything you consider inaccurate.

## Contact

Aditya Rekhe — adityarekhe1030@gmail.com
