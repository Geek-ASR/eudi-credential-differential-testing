# isomdl 0.2.0 — published crate omits value-digest binding and MSO validity checks

**Status: SENT 2026-09-17. Embargo expires 2026-10-17.**
Prepared 2026-09-16. Facts re-verified against crates.io, the repository and the
RustSec/OSV advisory databases on that date, and again on 2026-09-17 immediately before
sending — `isomdl` 0.2.0 still the only current release, not yanked, 4,846 downloads.

> **2026-09-17 — DELIVERED.** Sent by the reporter to `simon.bihel@spruceid.com` after the
> connector route failed twice (log below). The wire text sent is
> `OUTBOUND-isomdl-email.txt` verbatim. Covers D-15 (CLAIM-FORGERY) and D-16.
>
> **The 30-day window therefore runs 2026-09-17 → 2026-10-17**, or until a fixed release is
> published, whichever comes first. Thirty rather than ninety because there is no fix to
> develop: #132 and #133 are merged and verified, and the remediation is publication.
>
> **No acknowledgement policy exists** — SpruceID publishes no `SECURITY.md`, no org
> policy, no `security.txt`, and private vulnerability reporting is disabled. If no reply
> arrives by **2026-10-01**, follow up on the same thread; `tj.zhang@spruceid.com` was
> identified as a redundancy contact but deliberately not cc'd on the first send.
>
> **On expiry, if no release has shipped:** the stated intent is to request a RustSec
> advisory for 0.2.0 so `cargo audit` warns downstream users. Re-verify crates.io first —
> this is the only report whose remediation could land without any reply to us.

> **Delivery log.** 2026-09-16: sending to `simon.bihel@spruceid.com` was authorised and
> attempted through the Gmail connector. Both `send_message` and `create_draft` were
> refused for **insufficient OAuth scope** — the connector holds read-level access only,
> while sending requires `gmail.send` and drafting requires `gmail.compose` /
> `gmail.drafts`. **No message was delivered and no draft was created.** The exact wire
> text is preserved at `OUTBOUND-isomdl-email.txt` (To + Subject + body, paste-ready).
> Pending either re-authorisation of the connector with send scope, or manual send.
> The 30-day window below starts on the date of actual delivery, not this date.
>
> **2026-09-17 — facts re-verified, second attempt, still undelivered.** Before retrying,
> every claim in this report was re-checked against crates.io: `isomdl` **0.2.0 remains the
> latest published version, not yanked**, created 2025-10-09, 4,846 all-time downloads, with
> no release since. The report's claims therefore still hold and the text is accurate as
> sent. The send was retried and **refused again with an identical insufficient-scope
> error**. **No further automated attempts will be made.** Delivery requires either
> re-authorising the Gmail connector with `gmail.send`, or sending
> `OUTBOUND-isomdl-email.txt` manually.

- **Recipient:** Simon Bihel (`sbihel`) — crates.io owner of `isomdl`, author and merger
  of both fixes referenced below. Cc: `wyc`, `github:spruceid:standards`.
- **Channel — private email, by direct address.** No *published* channel exists:
  `spruceid/isomdl` has no `SECURITY.md`, the `spruceid/.github` org repository has none,
  `spruceid.com/.well-known/security.txt` returns 404, and GitHub private vulnerability
  reporting is disabled (`private-vulnerability-reporting` → `{"enabled": false}`).
  But the maintainers are directly reachable: `simon.bihel@spruceid.com` is `sbihel`'s own
  author address in the public commit history of this repository, and the team uses
  `@spruceid.com` throughout. **Send to `simon.bihel@spruceid.com`**, optionally cc
  `tj.zhang@spruceid.com` for redundancy.
- **Escalation, not first resort:** a public issue is the fallback if there is no reply
  within the window below — not the opening move. The report asks them to publish a
  security policy so the next reporter does not have to derive an address from git
  metadata.

---

## Summary

`isomdl` 0.2.0 — currently the latest version on crates.io — verifies the COSE_Sign1
signature over the MSO but never binds the disclosed `IssuerSignedItem` values to the
MSO's `valueDigests`, and never checks `ValidityInfo`. A holder can therefore alter
element values, or add elements that were never issued, while reusing the genuine issuer
signature, and the forged values are returned to the relying party.

**You have already fixed both issues.** PR #132 ("Fix digest verification") and PR #133
("Fix MSO validity period verification") were merged on 2026-07-14. Neither fix has been
published: `cargo add isomdl` today still installs the vulnerable code. The purpose of
this report is to ask for a release, not to report unknown bugs.

## Affected version

| | |
|---|---|
| Affected | `isomdl` 0.2.0, published 2025-10-09 — the latest published version, not yanked |
| Also published | `isomdl` 0.1.0 (2022-03-29) |
| Fixed in | `main`, since commits `3b31f1b` (#132) and `fcb49d15` (#133), merged 2026-07-14 |
| Released fix | **none** — no release or tag has been cut since `isomdl/v0.2.0` |
| Exposure | ~11 months since the vulnerable release; ~2 months since the fixes merged |

## Issue 1 — no value-digest binding (data-element authenticity bypass)

`issuer_authentication()` in the released crate verifies only the issuer's signature over
the MSO. It never recomputes the digest of a returned `IssuerSignedItem` and compares it
against the corresponding entry in the MSO's `valueDigests`, which is step 3 of the
ISO/IEC 18013-5 §9.3 validation procedure.

Consequences observed against the released crate, each with the *genuine, unmodified*
issuer signature:

- An **altered** element value verifies and is returned: `age_over_18` was changed from a
  boolean to the string `"FORGED"`. A relying party gating access on an age assertion
  would consume that value.
- An **injected** element that appears nowhere in the MSO verifies and is returned:
  `is_admin: true` under `digestID` 99.
- Where an element is duplicated with a conflicting value, the attacker's copy is the one
  surfaced (`given_name: "FORGED"`).

These were measured with a content oracle — the test reads back what the verifier hands
the caller — rather than inferred from the absence of a check.

### Evidence in the released code

At tag `isomdl/v0.2.0`:

- `verify_value_digests` does not exist; `authentication/mdoc.rs` is 97 lines there
  against 493 on `main`.
- `issuer_authentication` returns `Result<(), Error>`, not `Result<Mso, Error>`.
- The `Error` enum has no digest-mismatch variant.
- `reader.rs`, `presentation/mod.rs`, `device.rs`, `mso.rs` and `authentication/mod.rs`
  contain zero occurrences of `value_digests.get` or `digest_algorithm.digest`.

### Confirmation that the merged fix resolves it

A build pinned to `fcb49d15` rejects the same inputs, with
`digest mismatch for element "age_over_18"` and
`MSO has no digest for digestID DigestId(99)`. Remediation is verified, not assumed.

## Issue 2 — `ValidityInfo` never checked

An mdoc whose MSO `ValidityInfo.validUntil` lies in the past (tested with 2021) verifies
successfully against the released crate. There is no `check_mso_validity` and no
validity-window logic anywhere on the issuer-authentication path, so an expired or
not-yet-valid credential is indistinguishable from a current one.

Pinned to `fcb49d15`, the same input is correctly rejected with `MSO is expired`.

## Impact

Issue 1 is a claim-forgery rather than lenient parsing: attacker-chosen values reach the
relying party carrying a valid issuer signature, so an application cannot detect the
substitution downstream. Any deployment using 0.2.0 to verify mdocs — mDL, EUDI PID or
otherwise — accepts credential contents that the issuer never attested. Issue 2 removes
the expiry guarantee. The crate has 4,846 all-time downloads.

## Remediation

1. **Publish a release from `main`.** This needs no new code — both fixes are merged and
   verified. This is the single change that protects users.
2. **Consider yanking 0.2.0.** Yanking does not break existing lockfiles but stops new
   dependents from selecting a version with no value-digest binding.
3. **Consider a RustSec advisory.** No advisory currently exists for `isomdl` in either
   the RustSec advisory database or OSV, so `cargo audit` cannot warn anyone. An advisory
   with a patched range would reach downstream users who cannot track the repository.
4. **Enable a private security channel** — GitHub private vulnerability reporting, or a
   `SECURITY.md` — so future reports need not be public by default.

## Reproduction

The findings come from a differential-testing study of EUDI credential-format libraries.
Reproduction cases are `mdoc/forge-data-element`, `mdoc/inject-element` and
`mdoc/expired-validity`, run against both the released crate and a build pinned to
`fcb49d15`, so released-versus-fixed behaviour is measured side by side. I can share a
self-contained proof of concept privately on request, ahead of any publication.

## Disclosure intent

I would like to agree a timeline rather than impose one. My proposal, which I am happy to
adjust:

- The underlying defect is already public in the #132 diff, so a long embargo protects
  nobody. The meaningful variable is how quickly a fixed release reaches users.
- I would prefer to hold any public write-up until a release is published, or for **30
  days** from this report, whichever comes first — 30 rather than the customary 90
  because there is no fix to develop, only to publish.
- If no release appears in that window, I intend to request a RustSec advisory for 0.2.0
  so that `cargo audit` users are warned. I would rather do that with you than around you.

This work will be described in an academic paper on credential-format verifier behaviour.
Findings are reported to maintainers before publication, and I am glad to share the
relevant text with you in advance and to correct anything you consider inaccurate.

## Contact

Aditya Rekhe — adityarekhe1030@gmail.com
