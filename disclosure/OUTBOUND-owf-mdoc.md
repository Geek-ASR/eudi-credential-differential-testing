# @owf/mdoc 0.8.0 — the envelope `docType` check is unreachable for issuer-signed presentations

**Status: SENT 2026-09-17.**
Prepared 2026-09-16. Facts re-verified against npm and the published 0.8.0 bundle on that
date — the same day 0.8.0 was released — and again on 2026-09-17 immediately before
sending, with 0.8.0 still `latest`.

> **Delivery log, corrected 2026-12-15 from the mailbox.** The 2026-09-17 email to
> `security@openwallet.foundation` **bounced** ("address not found", 01:57 IST). The report was
> sent again at 01:59 IST to `support@openwallet.foundation`, which did not bounce. No reply on
> record. A correction was sent to `support@` on 2026-12-15, 00:54 IST
> (`OUTBOUND-owf-mdoc-correction-email.txt`).
>
> *Original entry:* **2026-09-17: sent** by the reporter to `security@openwallet.foundation`,
> the address the `identity-common-ts` `SECURITY.md` mandates, using that policy's
> prescribed subject format verbatim. Covers D-13.
>
> **No acknowledgement window is stated** in their policy, unlike Meeco's. If no reply
> arrives within two weeks (by **2026-10-01**), follow up before assuming non-receipt.
>
> **Embargo: 90 days from acknowledgement** — approximately **2026-12-16** if acknowledged
> promptly.
>
> **Re-verify before any public write-up.** This vendor published 0.8.0 mid-study and it
> changed two results; the finding is pinned to that release, and a 0.8.1 or 0.9.0 could
> move it again. `make reproduce` against the then-current version is the check.

- **Covers:** internal ref D-13.
- **Recipient / route:** **email `security@openwallet.foundation`.** The
  `openwallet-foundation-labs/identity-common-ts` `SECURITY.md` mandates this address and
  states *"Please do NOT report security vulnerabilities through public GitHub issues."*
- **Prescribed subject format** (from the policy):
  `[SECURITY] identity-common-ts: envelope docType check unreachable for issuer-signed presentations`
- **Timing note:** 0.8.0 was published on 2026-09-16, the same day this was measured. The
  report is written against the *released* 0.8.0 bundle, not against `main` or an alpha.

---

## Summary

0.8.0 adds a check that the document's `docType` matches the mobile security object's
`docType`. Thank you — that is the right check, and it closes a real gap that 0.7.0 had.

However, it is placed inside `DeviceResponse.verify()`, **after** device authentication, and
there is no equivalent comparison anywhere in `IssuerSigned.verify()`. As a result, any
credential verified as an issuer-signed artifact — that is, without device authentication —
never reaches the check, and a document whose unsigned envelope `docType` contradicts the
signed MSO still verifies successfully in 0.8.0.

## Affected version

| | |
|---|---|
| Affected | `@owf/mdoc` 0.8.0 — latest on npm, published 2026-09-16 |
| Previously | 0.7.0 — same behaviour, but with no docType check present at all |
| Path affected | `IssuerSigned.verify()` — issuer-signed presentations without device auth |
| Path unaffected | `DeviceResponse.verify()` — where the new check does sit |

## What was measured

Against the published 0.8.0 bundle, with a legitimate trust anchor supplied and chain
validation enabled (the library's default):

| Case | 0.7.0 | 0.8.0 |
|---|---|---|
| Valid baseline (control) | accept | accept |
| Envelope `docType` set to `org.attacker.fake.1`, signed MSO untouched | accept | **accept** |
| Duplicate `elementIdentifier` in one namespace | accept | **reject** ✅ |

The control accepts on both versions, so 0.8.0 is not rejecting or accepting indiscriminately
— which is what makes the middle row meaningful. The third row is included deliberately: it
is a check 0.8.0 **fixed**, and it demonstrates that a newly added check on the
issuer-signed path does take effect, which is precisely what the docType check does not do.

## Why it cannot fire

In the published `dist/index.mjs`:

- The check is at **lines 3573–3578**, inside `DeviceResponse.verify()` (class declared at
  3505, method at 3536), within the `for (const document of documents ?? [])` loop:

  ```js
  check: "The docType of the document must match the docType of the mobile security object.",
  category: "ISSUER_AUTH",
  ```

- It is preceded, at **line 3558**, by
  `await document.deviceSigned.deviceAuth.verify({ … })`. Device authentication must
  therefore succeed before the docType comparison is reached.

- `IssuerSigned.verify()` (class at 2713, method at **2751–2816**) contains **zero**
  occurrences of `docType`. The path that verifies an issuer-signed credential has no
  envelope-versus-MSO comparison at all.

- For an issuer-signed artifact, `DeviceResponse.decode()` throws before any of this:
  `Error decoding DeviceSigned ✖ Expected map, received undefined`.

There is a separate `docType` comparison at line 3622, but it is inside the static
`DeviceResponse.createDocument()` helper and compares the MSO against a
`docRequest.itemsRequest.docType`. That is response *construction*, not verification, so it
offers a verifier no protection.

One observation you may find useful: the check is categorised `ISSUER_AUTH`, yet it is
gated behind device authentication. An issuer-authentication check that cannot run unless
device authentication succeeds seems likely to be a placement accident rather than an
intended scope.

## Impact

A relying party that reads the envelope `docType` — the natural place to look when routing
or type-checking a received credential — can be told it holds a different credential type
than the issuer actually attested. No claim values are forged, so this is credential-type
confusion rather than claim forgery, but type confusion can misroute authorisation
decisions: a document presented as one credential type while signed as another.

This matters most for issuance and issuer-signed flows, and for any OID4VP-style
presentation verified without device authentication.

## Normative basis

The ISO/IEC 18013-5 §9.3 validation procedure lists as **step 4**: *"Verify that the DocType
in the MSO matches the relevant DocType in the Documents structure."* Your own source cites
"18013-5 9.3.1 step 4" at this exact check, which is where I obtained the clause reference —
the standard itself is paywalled. Independent corroboration: pyMDOC-CBOR's
`docs/DIAGN-VALIDATE.md` reproduces the numbered procedure verbatim, and walt.id's verifier
documentation enumerates the same steps.

For comparison, `@auth0/mdl` 3.0.1 rejects the identical document with *"The issuerAuth
docType must be org.attacker.fake.1"*, on the issuer-signed path.

## Suggested fix

Perform the docType comparison where it applies to both paths — either inside
`IssuerSigned.verify()`, or in `DeviceResponse.verify()` **before**
`deviceSigned.deviceAuth.verify(...)` rather than after it. The comparison needs only
`document.docType` and `issuerAuth.mobileSecurityObject.docType`, both of which are already
available at that point.

## Reproduction

This comes from a differential-testing study of EUDI credential-format libraries, in which
the same adversarial documents are presented to several independent implementations and
their accept/reject decisions compared. The relevant case is
`mdoc/envelope-doctype-mismatch`, run against 0.7.0 and 0.8.0 side by side with a
valid-baseline control. I can share a self-contained proof of concept privately on request,
ahead of any publication.

**Scope caveat, stated plainly:** I measured the issuer-signed path. I did **not** measure a
full `DeviceResponse` carrying valid device authentication, so I cannot confirm from
measurement that the check fires correctly there — only that the code sits on that path. If
you find it does fire there, the finding narrows to placement rather than function, and I
would be glad to correct my write-up accordingly.

## Disclosure intent

I would like to agree a timeline rather than impose one. My proposal, which I am happy to
adjust:

- A **90-day** coordinated-disclosure window from acknowledgement.
- The fix is largely written already — it is a placement change rather than new logic — so
  a shorter window may suit you, and I am happy to follow your judgement.
- I am glad to re-run the same corpus against a candidate build before you release.

This work will be described in an academic paper on credential-format verifier behaviour.
Findings are reported to maintainers before publication, and I am glad to share the relevant
text with you in advance and to correct anything you consider inaccurate. The
duplicate-`elementIdentifier` fix in 0.8.0 will be reported as a fix, with the version that
introduced it.

## Contact

Aditya Rekhe — adityarekhe1030@gmail.com
