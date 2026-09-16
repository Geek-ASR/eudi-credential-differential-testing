# Lab Notebook

Chronological record of decisions, findings, and dead-ends. Good for the paper's
methodology section and for reproducibility/honesty.

## 2026-09-15 — Project bootstrapped; first end-to-end differential run

**Environment (this machine):** git ✓, Python 3.12.10 ✓, Node 23 ✓, Java 23 ✓, make ✓.
**Missing:** Docker, Rust (cargo), Go. → Docker is only needed for the *reproducible
artifact*; development proceeds with native/in-process adapters. Rust/Go/Docker adapters
deferred until available on the researcher's machine.

**Built:** Python harness (`harness/`): data model + oracle labels, adapter contract,
real adapter for the OpenWallet `sd-jwt` Python lib (v0.10.4), SD-JWT-VC valid baseline
generator, 9 mutation operators, orchestrator, metrics/report, `run_demo.py`.

**First result:** `sd-jwt-python@0.10.4` scored **8/8 (100%)** validation-strictness on
the initial corpus (valid baseline accepted; all 8 attacks rejected). Expected for the
well-maintained reference lib — the interesting signal will come from cross-implementation
divergence once rust/java/ts adapters are added.

**FINDING #1 (methodological — matters for the paper):** With a KB-JWT present, the
disclosure-tampering attacks `forge_disclosure_value` (SD-5) and `unmatched_disclosure`
(SD-6) are caught by the KB-JWT `sd_hash` check (SD-12), *not* by the `_sd`
digest-recomputation path. Evidence: both rejected with `ValueError: Invalid digest in
KB-JWT`, i.e. the KB hash, not an `_sd` mismatch. **Implication:** key binding can *mask*
a broken `_sd` digest check. A verifier with a faulty `_sd` path would still pass these
tests whenever KB is present. → The corpus MUST include **KB-absent variants** (plain
SD-JWT, or verifier not expecting holder binding) to exercise SD-5/SD-6 in isolation.
This is both a test-design requirement and a candidate real-world blind spot to probe in
every library. (This kind of independent-defense separation is what makes the study
rigorous rather than a checkbox pass/fail.)

**Also noted:** `missing-key-binding` currently rejects via a JWS parse error on the empty
KB slot rather than an explicit "KB required" policy check. Cleaner variant: present a
plain SD-JWT (no KB segment at all) while the verifier expects holder binding.

### Next actions (priority order)
1. ~~Add KB-absent baseline + re-run SD-5/SD-6 there.~~ ✅ done (see below).
2. Add adapters for other implementations — start with a Node/TS SD-JWT lib.
3. Implement SD-3, SD-4, SD-12, SD-13, SD-15/16 operators.
4. Stand up Docker so rust/java/go adapters + a pinned reproducible artifact work.
5. Begin mdoc track (pyMDOC-CBOR adapter + MD-* operators).

## 2026-09-15 (cont.) — KB-absent variants + content-aware severity oracle

Added `make_baseline_no_kb()` and ran the digest-family operators against it.

**FINDING #2 (conformance bug, sd-jwt-python 0.10.4; MEDIUM severity):** With **no
KB-JWT**, the library **silently drops** disclosures whose digests are unmatched
(`forge_disclosure_value`, `unmatched_disclosure`) and returns a verified payload,
instead of **rejecting** the presentation as RFC 9901 §7.3 requires ("...the SD-JWT
MUST be rejected"). Mechanism (confirmed in source `sd_jwt/common.py`): disclosures are
keyed by hash in `_create_hash_mappings`; the payload is reconstructed by looking up only
the digests referenced by `_sd`, so an unmatched disclosure is never looked up → dropped.
Only *duplicate* hashes (explicit check) and, when present, the KB `sd_hash` trigger
rejection. → With KB present, all these are caught (Finding #1); the bug is exposed only
in the KB-absent path.

**Severity is honestly MEDIUM, not critical.** Content oracle (below) confirms the
attacker's value does NOT enter the verified payload:
- `forge_disclosure_value/nokb`: `given_name` becomes *absent* (not "Mallory").
- `unmatched_disclosure/nokb`: injected `is_admin` is *absent* (not true).
So this is lenient parsing / spec deviation (could cause downstream "missing claim"
logic errors or mask tampering), NOT claim forgery/injection. Reporting it as forgery
would be wrong.

**METHODOLOGY UPGRADE (important for the paper):** accept/reject is not enough — the
oracle must inspect the *verified payload content*. Added `TestCase.security_assert`
({forbidden_values, forbidden_claims}) and `assertion_violated()`; analysis now
distinguishes **CLAIM-FORGERY** (attacker content enters payload → CRITICAL) from
**LENIENT-ACCEPT** (bad disclosure dropped → MEDIUM). This content-oracle is itself a
methodological contribution and is what lets us assign defensible severities.

Current state: sd-jwt-python scores **11/13 (85%)** strictness; the 2 misses are both
LENIENT-ACCEPT in the KB-absent digest path. To confirm/deny before any disclosure:
re-test once we have ≥1 more implementation (cross-impl divergence) and check whether
other libs reject cleanly (which would confirm sd-jwt-python is the outlier).

## 2026-09-15 (cont.) — Second implementation + CONFIRMED cross-impl divergence

Added a **Node/TypeScript adapter** for `@sd-jwt/core` (SD-JWT JS) v0.20.1 as a
subprocess adapter (`adapters/node/verify.js` speaks the harness JSON protocol; issuer
sig verified with `jose` + issuer JWK, KB verified against `cnf.jwk`). Cross-language
interop confirmed: the TS lib verifies Python-issued credentials for both KB and no-KB
baselines and returns the correct disclosed claims.

**FINDING #2 CONFIRMED as a cross-implementation divergence (RQ1).** On the two
KB-absent digest cases the libraries disagree:

| case | sd-jwt-python 0.10.4 | @sd-jwt/core 0.20.1 |
|------|----------------------|---------------------|
| forge-disclosure-value/nokb | **accept** (silent drop) | **reject** |
| unmatched-disclosure/nokb   | **accept** (silent drop) | **reject** |

The TS lib rejects with the *correct* reason: `SDJWTException: Unreferenced
disclosure(s) detected` = RFC 9901 §7.3. So sd-jwt-python is the **outlier**: it fails
to reject unreferenced/forged disclosures when no KB is present. Strictness:
python **11/13 (85%)**, sd-jwt-js **13/13 (100%)**. Disagreement rate **2/15**.

This is a clean, defensible, correctly-reasoned divergence — exactly the RQ1/RQ2 signal
the study is designed to produce. Severity remains MEDIUM (lenient parsing / spec
deviation; no claim forgery). It is now a candidate for coordinated disclosure to the
sd-jwt-python maintainers once corroborated with a third implementation and a minimal PoC.

### Next actions
1. Add a 3rd implementation (Java/Authlete or Rust) to triangulate the divergence.
2. Implement more operators — expand the corpus breadth. (partially done below)
3. Docker for pinned reproducible artifact; then the mdoc track.

## 2026-09-15 (cont.) — Advanced operators: corpus 15 → 20; Finding #3

Added `sdjwt_advanced.py` with 5 operators needing custom issuance/re-signing
(hand-built KB-JWTs + issuer re-sign helpers, all validated: a correctly-crafted KB is
accepted by both libs). New coverage: SD-3 (alg confusion HS256), SD-4 (unregistered
`_sd_alg`), SD-13 (cnf/rogue-key), SD-14 (`kb_wrong_typ`, `kb_stale_iat`).

Results (20 cases, 2 adapters): strictness **python 15/18 (83%)**, **sd-jwt-js 17/18
(94%)**; cross-impl disagreements still **2/20** (the Finding #2 pair).

Clean NEGATIVES (both reject, correct reasons — good coverage, shows both robust):
- SD-13 cnf-key-mismatch → both reject (KB sig not from cnf key).
- SD-14 kb-wrong-typ → both reject.
- SD-3 alg-confusion-HS256 → both reject (neither misuses the public key as HMAC secret).
- SD-4 sd-alg-unregistered → both reject; Python "Invalid hash algorithm", Node
  "Invalid _sd_alg: sha-256-totally-made-up". Both explicitly validate `_sd_alg`.

**FINDING #3 (shared insecure default + capability gap; LOW–MEDIUM):** By **default**
neither library enforces KB-JWT `iat` freshness — a **one-year-old** KB is accepted
(`kb-stale-iat` → LENIENT-ACCEPT on both). Fairness-verified precisely:
- `@sd-jwt/core`: accepts by default, but **rejects when `keyBindingMaxAgeSeconds` is
  set** ("Key Binding JWT is too old") → enforcement is **opt-in**.
- `sd-jwt-python`: `SDJWTVerifier` exposes **no freshness parameter** → **cannot** enforce
  KB `iat` freshness at all → a capability gap that widens the replay window.
Spec note: RFC 9901 §8 treats KB `iat` checking as required-with-an-acceptable-window;
we label REJECT and discuss the SHOULD/MUST nuance in the writeup. (I first mis-tested
this because verify.js didn't forward the max-age option; fixed verify.js to pass
`keyBindingMaxAgeSeconds`/`requiredClaimKeys`, then re-verified.)

**Two complementary result types now in hand:** (a) a DIVERGENCE (Finding #2:
python-lenient vs js-strict on unmatched disclosures, no KB), and (b) a SHARED weakness
(Finding #3: KB freshness off by default in both). Plus broad negatives showing where
both libraries are solid. This mix is exactly what a rigorous RQ1–RQ3 story needs.

### Next actions (updated)
1. Triangulate with a 3rd implementation (Authlete Java) — is python's leniency unique?
2. ~~Start the mdoc / CBOR-COSE track~~ ✅ done (below).
3. Remaining SD operators: SD-8 decoy, SD-12 sd_hash-tamper, SD-15/16 encoding, SD-17 exp/nbf.
4. Docker + pinned reproducible artifact (`make reproduce`).

## 2026-09-16 — mdoc (CBOR/COSE) track live; first CLAIM-FORGERY; RQ4 insight

Added the mdoc half: `mdoc_baseline.py` (issue via pyMDOC-CBOR 1.4.0 with its demo
key/cert fixtures), `mdoc_mutations.py` (7 cases), `mdoc_pymdoccbor_adapter.py`
(bool verifier; captures the library's stdout diagnostics as evidence). mdoc blobs are
CBOR, carried base64 in `TestCase.presentation`.

Corpus now **27 cases / 3 adapters**. Strictness: python **15/18 (83%)**,
sd-jwt-js **17/18 (94%)**, pymdoccbor **4/6 (67%)**.

Operators deliberately mirror the SD-JWT ones so the stacks are comparable on identical
attack semantics: `forge_data_element`≈`forge_disclosure_value`,
`inject_element`≈`unmatched_disclosure`, `tamper_mso_signature`≈`tamper_issuer_signature`.

**FINDING #4 (HIGH impact — first CLAIM-FORGERY in the study).** pyMDOC-CBOR's
`verify()` performs **no X.509 trust-anchor validation by default**. An mdoc minted by a
completely unrelated **self-signed attacker issuer**, carrying forged claims
(`given_name: "Mallory"`), verifies as **True**, and the forged value **enters the
payload** a relying party would consume → classified CLAIM-FORGERY by the content
oracle. Fairness-verified (after first botching it by passing DER bytes instead of
`Certificate` objects): with `trusted_root_certs=[<legit DS cert>]` the same credential
is correctly **rejected** ("DS certificate not signed by any trusted root") while the
legitimate credential still verifies. So enforcement exists but is **opt-in**; the
library does print a warning telling you to pass `trusted_root_certs`. Honest framing:
an *insecure-default / API-footgun*, not a hidden crypto bug — but the consequence is
complete issuer-authenticity bypass, which is strictly worse than Findings #2/#3.

**FINDING #5 (conformance gap, no opt-in available).** MSO `validityInfo` is **never
checked**. An mdoc with `validUntil: 2021-01-01` (5+ years past) verifies as **True**.
Source-confirmed: the only date logic in `mso/verifier.py` checks the **DS
certificate's** `not_valid_before/after_utc`, and it sits *inside* `attest_public_key`
after the trusted-root loop — i.e. it runs only on the anchored path and concerns the
certificate, never the MSO. There is **no parameter** to enable `validityInfo`
checking. (Extra evidence of neglect: the issuer sets `validFrom = now` regardless of
the requested `issuance_date`, so our expired credential has the incoherent window
validFrom 2026 > validUntil 2021 — and still passes.)

**RQ4 — first substantive JOSE-vs-COSE insight (architectural, not just empirical).**
The two stacks differ in *where issuer trust lives*:
- **SD-JWT-VC (JOSE):** the verifier must supply the issuer key out-of-band
  (`cb_get_issuer_key`). Trust is **structurally forced** — you cannot verify without
  first deciding whose key you accept.
- **mdoc (COSE):** the DS certificate travels **in-band** (COSE unprotected header 33 /
  x5chain). The verifier can therefore "successfully verify" a credential without ever
  deciding whether the issuer is trusted — and pyMDOC-CBOR's default does exactly that.
So the in-band-trust design admits a failure mode the out-of-band design *cannot* have.
Neither stack is uniformly safer, and the weaknesses sit in **different rule families**:
pymdoccbor is **stricter** than sd-jwt-python on digest binding (it rejects both
`forge_data_element` and `inject_element`, which sd-jwt-python leniently accepts) but
**weaker** on trust-anchor and validity. That asymmetry is a genuinely publishable RQ4
result rather than a "which library is better" scoreboard.

## 2026-09-16 (cont.) — Implementation lineage caveat + auth0/mdl API asymmetry

**METHODOLOGICAL FINDING (affects validity of every cross-impl claim): "independent"
implementations often are not.** `@animo-id/mdoc`'s README states it is *"based on"*
[auth0/mdl](https://github.com/auth0-lab/mdl) (README line 226), and its export surface
is near-identical to `@auth0/mdl`. Treating the two as independent data points would
invite correlated-bug error: a shared-ancestry defect would look like independent
confirmation. **Rule adopted for this study: every implementation is provenance-checked
(repo, README attribution, export-surface similarity) and labelled `independent` or
`derivative-of-X`; only independent implementations count toward agreement/divergence
statistics, derivatives are reported separately** (they are still interesting — do they
inherit or fix the parent's defects?). This provenance analysis of the VC implementation
ecosystem is itself a contribution; naive "N implementations agree" claims are unsound.
Current mdoc pair: **pymdoccbor (Python) vs @auth0/mdl (TS) = independent**;
`@animo-id/mdoc` = derivative of @auth0/mdl.

**API-level evidence (not yet a measured result) that Findings #4/#5 are
library-specific rather than format-inherent.** Reading `@auth0/mdl`'s types:
- `Verifier` **constructor requires** `issuersRootCertificates: string[]` — you cannot
  even construct a verifier without declaring IACA trust anchors.
- `verify(..., { disableCertificateChainValidation?: boolean })` — chain validation is
  **on by default** and must be *explicitly disabled* (opt-**out**).
- Its assessment IDs include `ISSUER_AUTH.MsoValidityAtVerificationTime` — MSO validity
  *is* checked, plus `DEVICE_AUTH.*` (DeviceSignature/Mac, SessionTranscript) and
  `DATA_INTEGRITY.AttributeDigestMatch`.
This is the exact mirror image of pymdoccbor's defaults (trust anchors off-by-default;
MSO validityInfo never checked). **Hypothesis to confirm by measurement:** the same rules
(MD-2, MD-3) are enforced by @auth0/mdl and not by pymdoccbor → divergence, and the COSE
in-band-trust design *admits* the footgun while a mandatory-anchor API closes it. Sharpens
RQ4: the format enables the failure mode, the API decides whether it happens.

### Next actions
1. Triangulate SD-JWT leniency with a 3rd implementation (@meeco/sd-jwt — independent of
   `@sd-jwt/*`; note `@hopae/sd-jwt` shares @sd-jwt's lineage so it does NOT count).
2. Add a 2nd **mdoc** implementation (e.g. `animo/mdoc` TS) — are #4/#5 library-specific
   or ecosystem-wide? This is the highest-value next step for the mdoc half.
3. Remaining operators: SD-8/12/15/16/17; MD-5/6/7/9/10/11 (esp. MD-6/MD-7 device auth +
   SessionTranscript replay, and MD-9 CBOR canonicality).
4. Docker + pinned reproducible artifact.

## 2026-09-16 (cont.) — Finding #2 TRIANGULATED; auth0/mdl comparison inconclusive

**FINDING #2 CONFIRMED BY A THIRD, INDEPENDENT IMPLEMENTATION.** Added `@meeco/sd-jwt`
1.2.4 (separate codebase from the `@sd-jwt/*` lineage; `@hopae/sd-jwt` was rejected as a
candidate because it shares @sd-jwt's ancestry). On the KB-absent corpus it scores
**5/5 MUST-REJECT** and accepts the valid baseline:

| case (KB-absent) | sd-jwt-python | @sd-jwt/core | @meeco/sd-jwt |
|---|---|---|---|
| valid-baseline | accept ✓ | accept ✓ | accept ✓ |
| forge-disclosure-value | **accept** | reject ✓ | **reject** ✓ |
| unmatched-disclosure | **accept** | reject ✓ | **reject** ✓ |
| duplicate-disclosure | reject ✓ | reject ✓ | reject ✓ |
| issuer-alg-none | reject ✓ | reject ✓ | reject ✓ |
| tampered-issuer-signature | reject ✓ | reject ✓ | reject ✓ |

meeco's rejection reason — *"One or more Disclosures were not referenced by digest"* —
matches @sd-jwt/core's *"Unreferenced disclosure(s) detected"*, i.e. both independently
implement RFC 9901 §7.3. **sd-jwt-python is therefore a lone outlier (1 of 3).** That is
strong enough for coordinated disclosure. Wiring validated by a diagnostic: meeco's
`verifier` callback receives the full 3-segment JWT, so the rejections are genuine, not
an artifact of a mis-wired signature check.

*Side observation (capability gap, not a failed check):* `verifySDJWT` takes no
expected-`aud`/`nonce` parameters and delegates KB entirely to an optional callback, so
@meeco/sd-jwt performs no audience/nonce/freshness matching itself. Reported as a
capability gap — the caller must do it.

**auth0/mdl comparison: INCONCLUSIVE — explicitly NOT a finding.** The first probe
rejected *all three* mdoc blobs, but the reasons expose a fixture defect, not library
behaviour: legit → *"One of intermediate certificates is not a CA certificate"*,
attacker/expired → *"No valid certificate paths found"*. pymdoccbor's demo `cert_info`
produces a self-signed leaf that is not CA-capable, so @auth0/mdl's mandatory chain
validation fails universally — **including on the legitimate baseline**. Discipline
applied (same as the hand-crafted KB): *until the valid baseline is accepted, no
conclusion may be drawn about MD-2/MD-3 in that library.* Prerequisite now in progress:
issue mdocs under a proper IACA root CA → DS certificate chain (correct
basicConstraints/keyUsage) via `MdocCborIssuer.new(x509_chain=...)`, then re-run.

## 2026-09-16 (cont.) — mdoc comparison RESOLVED: #4 and #5 are library-specific

Built proper IACA root CA → DS chains (correct `basicConstraints`/`keyUsage`, DS key
derived from the COSE signing key) and re-issued three blobs: **legit** (legit chain),
**attacker** (separate attacker root, forged claims), **expired** (legit chain, MSO
`validUntil` 2021).

**Lifecycle mismatch discovered — and mitigated (threat to validity, must appear in the
paper).** The two mdoc libraries verify *different artifacts*: `pymdoccbor.verify()`
validates an **issuer-signed document** (issuance artifact), while
`@auth0/mdl.Verifier.verify()` validates a full **DeviceResponse** (presentation
artifact) and therefore demands DeviceAuth + SessionTranscript — it failed with *"The
document is not signed by the device."* A naive head-to-head on the same blob is **not
apples-to-apples**. Mitigation: use auth0's `onCheck` callback to collect per-check
assessments and compare **only the `ISSUER_AUTH` and `DATA_INTEGRITY` categories**,
treating `DEVICE_AUTH` as out of scope for an issuance-artifact corpus. Device-auth /
SessionTranscript replay (MD-6/MD-7) needs a proper DeviceResponse corpus — future work.

**Gate satisfied first** (the rule I imposed after the earlier inconclusive run):
`legit` → **9 checks passed, 0 failed** across ISSUER_AUTH+DATA_INTEGRITY.

| blob | pymdoccbor 1.4.0 (default) | @auth0/mdl 3.0.1 (anchored) |
|---|---|---|
| legit | accept ✓ | all issuer-auth/data-integrity checks pass ✓ |
| attacker (untrusted issuer, forged claims) | **accept — CLAIM-FORGERY** | **FAILED** `ISSUER_AUTH/ISSUER_CERTIFICATE_VALIDITY` ("No valid certificate paths found") |
| expired (MSO validUntil 2021) | **accept** | **FAILED** `ISSUER_AUTH/MSO_VALIDITY_AT_VERIFICATION_TIME` |

**Conclusion: Findings #4 and #5 are library-specific divergences, not properties of the
mdoc format.** @auth0/mdl enforces both rules that pyMDOC-CBOR does not. This sharpens
RQ4 considerably: the COSE/in-band-trust design *admits* the trust-anchor footgun, but a
mandatory-anchor API (auth0 requires `issuersRootCertificates` in the constructor and
makes chain validation opt-**out**) closes it, while an optional-anchor API
(pymdoccbor's `trusted_root_certs=None` default) leaves it open. **The format enables the
failure mode; the API design decides whether it occurs.** That is a much stronger claim
than "library X is worse than library Y", and it generalises to a design recommendation.

*Self-correction logged:* the `@meeco/sd-jwt` adapter was imported into `run_demo.py` but
never appended to the `adapters` list, so it silently did not run in one iteration —
caught by noticing it was absent from the strictness table. Fixed.

### Next actions
1. Make the auth0/mdl comparison **permanent**: a category-filtered mdoc adapter in the
   harness (not just a probe), so the mdoc divergences are reproducible via `run_demo`.
2. Build a real **DeviceResponse** corpus to reach MD-6/MD-7 (device auth, SessionTranscript replay).
3. Coordinated disclosure prep: minimal PoCs for Finding #2 (sd-jwt-python) and #4/#5 (pymdoccbor).
4. Remaining operators; Docker + pinned artifact.

## 2026-09-16 (cont.) — meeco admissible; Finding #6; oracle self-correction

**Harness bug found and fixed (gate discipline paying off).** With `opts.kb` passed
unconditionally, `@meeco/sd-jwt` rejected the *valid* KB-absent baseline with "No holder
public key in SD-JWT". By my own rule — *no conclusions from an adapter whose valid
baseline fails* — all meeco KB-absent numbers were inadmissible. Fixed by supplying the
KB verifier only when the case expects holder binding. Both valid baselines now pass, so
meeco's results are admissible.

**ORACLE SELF-CORRECTION (severity was overstated — important for credibility).** The
`sd_alg_unknown` case was flagged **CLAIM-FORGERY** because I had written
`security_assert={"forbidden_values": {"given_name": "Alice"}}`. But "Alice" is the
*legitimate issuer's own claim*, not attacker-injected content — the assertion was simply
wrong. The actual defect is a verifier silently falling back to SHA-256 under an
unregistered `_sd_alg`: a spec deviation, i.e. **LENIENT-ACCEPT**. Assertion removed;
the case now classifies correctly. **Only one CLAIM-FORGERY remains in the whole study**
(mdoc untrusted-issuer), which is the one that genuinely admits attacker content.
Lesson recorded for the paper's methodology: a content oracle is only as good as its
assertions — assert on *attacker-controlled* values, never on legitimate ones.

**FINDING #6 (@meeco/sd-jwt key-binding omissions).** Evidenced from source, not inferred
from a failed grep: `KB_JWT_TYPE_HEADER = 'kb+jwt'` is defined and exported but appears
**only in `constants.js`** — it is never referenced in the verification path.
`verifier.js` only invokes `opts.kb.verifier(keyBindingJWT, holderPublicKey)`. Hence:
- KB `typ` is **never enforced** (`kb-wrong-typ` accepted; both other libs reject) — a
  genuine omission of SD-14;
- `aud`/`nonce` are **not offered at all** (`verifySDJWT` has no such parameters) — a
  *capability gap*, so `kb-wrong-aud`/`kb-wrong-nonce` acceptance is "no mechanism
  exists", not "check performed incorrectly".

**Final SD-JWT/mdoc numbers this session (27 cases × 4 adapters):**

| adapter | strictness | notes |
|---|---|---|
| `@sd-jwt/core` 0.20.1 | **17/18 (94%)** | only miss: KB `iat` freshness (opt-in) |
| `sd-jwt-python` 0.10.4 | 15/18 (83%) | lone outlier on unreferenced disclosures |
| `@meeco/sd-jwt` 1.2.4 | 13/18 (72%) | ⚠ mixes real omissions with capability gaps |
| `pymdoccbor` 1.4.0 | 4/6 (67%) | trust anchor + MSO validity off/absent |

⚠ **Scoring caveat (must be fixed before publication):** validation-strictness currently
conflates "the library checked and got it wrong" with "the library offers no mechanism".
meeco's 72% is therefore not directly comparable to the others. Next iteration: annotate
each (case, adapter) outcome as `enforced` / `no-mechanism` and report them separately.

### Next actions
1. Add `enforced` vs `no-mechanism` annotation so strictness is comparable across APIs.
2. Make the auth0/mdl comparison permanent (category-filtered mdoc adapter in-harness).
3. DeviceResponse corpus for MD-6/MD-7; remaining SD/MD operators.
4. Coordinated-disclosure PoCs: #2 (sd-jwt-python), #4/#5 (pymdoccbor), #6 (meeco).
5. Docker + pinned reproducible artifact.

## 2026-09-16 (cont.) — enforcement taxonomy: the scoreboard becomes a diagnosis

Implemented the fix for the scoring flaw I flagged earlier. Each adapter now declares
evidence-backed `mechanism_gaps` (operator → `no-mechanism` | `default-off`), and
outcomes are classified as:

**CLAIM-FORGERY** (attacker content reached the payload — realized impact) >
**MISSED-CHECK** (library could have checked; genuine defect) >
**DEFAULT-OFF** (mechanism exists, not on by default — insecure default) >
**NO-MECHANISM** (API cannot express the check at all).

Precedence rule: *realized impact outranks the explanation*. The mdoc untrusted-issuer
case is annotated `default-off`, yet still classifies as CLAIM-FORGERY because the forged
claim actually entered the payload. Severity is driven by consequence, not by excuse.

Two strictness figures are now reported, because one number cannot be fair across APIs
with different surface areas:

| adapter | default config | mechanism-adjusted | gaps |
|---|---|---|---|
| `@sd-jwt/core` 0.20.1 | 17/18 (94%) | 17/18 (94%) | 1 default-off |
| `sd-jwt-python` 0.10.4 | 15/18 (83%) | **15/17 (88%)** | 1 no-mechanism |
| `@meeco/sd-jwt` 1.2.4 | 13/18 (72%) | **13/15 (87%)** | 3 no-mechanism |
| `pymdoccbor` 1.4.0 | 4/6 (67%) | 4/5 (80%) | 1 no-mechanism |

**This materially changes the interpretation.** Under the raw score @meeco looked much
the weakest (72%); adjusted, it is 87% — it is not sloppier, it simply exposes fewer
knobs, and only **two** of its misses are genuine defects (KB `typ`, unregistered
`_sd_alg`). Likewise sd-jwt-python's real defect surface is the **two digest cases**, not
three. Reporting only the raw number would have defamed a library — precisely the kind of
unfair result a reviewer should catch, and exactly why this split matters.

**Genuine defect inventory (MISSED-CHECK + CLAIM-FORGERY only) — 5 total:**
- `pymdoccbor`: untrusted issuer → **CLAIM-FORGERY**
- `sd-jwt-python`: forge-disclosure-value/nokb, unmatched-disclosure/nokb
- `@meeco/sd-jwt`: kb-wrong-typ, sd-alg-unregistered

Everything else is an insecure default (1) or a capability gap (5) — still reportable and
still useful guidance for implementers and for the HAIP/eIDAS profile authors, but a
different class of claim. The taxonomy itself is a contribution: it converts a pass/fail
scoreboard into a *diagnosis* of why each verifier failed to reject.

### Next actions
1. Permanent category-filtered `@auth0/mdl` adapter (make the mdoc divergence reproducible
   in `run_demo`, not only in probe scripts).
2. DeviceResponse corpus → MD-6/MD-7 (device auth, SessionTranscript replay).
3. Remaining operators: SD-8/12/15/16/17, MD-5/9/10/11.
4. Coordinated-disclosure PoCs for the 5 genuine defects.
5. Docker + pinned reproducible artifact (`make reproduce`).

## 2026-09-16 (cont.) — @auth0/mdl permanent in-harness; mdoc comparison reproducible

The mdoc cross-implementation result no longer lives in throwaway probe scripts. Added
`verify_mdoc_auth0.js` + `MdocAuth0Adapter`, and rebuilt `mdoc_baseline.py` to issue
under a proper **IACA root CA → DS chain** (the fixture defect that previously made
@auth0/mdl reject even the legitimate credential).

**New modelling primitive: `skip_operators` — "unrepresentable", distinct from pass/fail.**
@auth0/mdl's `Verifier` constructor *requires* `issuersRootCertificates`, so an
anchor-less configuration cannot be expressed in that API at all. Scoring it as a pass or
a fail would both be wrong, so such (case, adapter) pairs are skipped outright. Trust
anchors are now always *carried* in `verify_params`, with a separate `use_anchor` flag
saying whether the configuration under test enables them — pyMDOC-CBOR defaults to
anchor-less (which is Finding #4), while @auth0/mdl always anchors.

*Bug caught by the gate, again.* First integration returned `error` on all five mdoc
cases even though the same script had just worked standalone. Cause was my plumbing, not
the library: `_params()` only supplied anchors for the anchored case, so auth0 correctly
reported "unrepresentable" everywhere. Because `mdoc/valid-baseline` came back
`error-on-valid`, auth0's numbers were inadmissible until fixed — the valid-baseline gate
did its job for the third time this project.

**Final mdoc comparison (both gates satisfied, fully reproducible via `run_demo`):**

| case | pymdoccbor 1.4.0 | @auth0/mdl 3.0.1 |
|---|---|---|
| valid-baseline | accept ✓ | accept ✓ |
| forge-data-element | reject ✓ | reject ✓ |
| inject-element | reject ✓ | reject ✓ |
| tamper-mso-signature | reject ✓ | reject ✓ |
| expired-validity | **NO-MECHANISM (accepts)** | **reject ✓** |
| untrusted-issuer (anchor-less default) | **CLAIM-FORGERY** | *unrepresentable — skipped* |
| untrusted-issuer (anchored) | reject ✓ | reject ✓ |

Strictness: **@auth0/mdl 5/5 (100%)**, zero gaps, versus **pymdoccbor 4/6 (67%) | 4/5
(80%)**. Flagged outcomes fell 16 → 11 once the plumbing was fixed (the five auth0
"errors" were mine). Genuine-defect inventory unchanged at **5**.

**RQ4, now fully evidenced.** Both mdoc findings are library-specific, and the mechanism
is an API-design difference rather than a format property: mdoc's in-band DS certificate
*permits* anchor-less verification, and pyMDOC-CBOR takes that option by default, while
@auth0/mdl makes anchors mandatory and chain validation opt-**out**. SD-JWT-VC cannot
exhibit the failure at all because the verifier must supply the issuer key out-of-band.
**The format enables the failure mode; the API decides whether it happens** — a design
recommendation, not a league table.

### Next actions
1. DeviceResponse corpus → MD-6/MD-7 (device auth, SessionTranscript replay), the main
   mdoc rules still untested.
2. Remaining operators: SD-8/12/15/16/17, MD-5/9/10/11.
3. Coordinated-disclosure PoCs for the 5 genuine defects.
4. Docker + pinned reproducible artifact (`make reproduce`), Zenodo DOI.
5. Start drafting: Table 1 + methodology are largely written from this notebook.

## 2026-09-16 (cont.) — SD-12 / SD-17 operators: 3 new defects; disclosure PoCs verified

Added two operators (corpus 27 → **29 cases**):
- **SD-12 `drop_disclosure_after_kb`** — delete a disclosure *after* the KB-JWT is signed,
  so the KB's `sd_hash` no longer covers what is presented. Isolates `sd_hash`
  recomputation from the `_sd` digest path.
- **SD-17 `expired_credential`** — issuer JWT with `exp` 24h in the past.

**SD-8 deliberately not implemented** and now marked *n/a* in Table 1: decoy digests are
random, so making one resolve to an attacker claim needs a SHA-256 preimage. Infeasible
by construction — a property, not a coverage gap.

**Three new genuine defects, each evidence-backed in source (not inferred):**

| # | library | defect | source evidence |
|---|---|---|---|
| D-6 | `sd-jwt-python` 0.10.4 | `exp`/`nbf` never enforced | literal **`# TODO: Check exp/nbf/iat`** at `sd_jwt/verifier.py:66` |
| D-7 | `@meeco/sd-jwt` 1.2.4 | KB `sd_hash` never validated | `sd_hash` appears in **0 files** across the whole dist |
| D-8 | `@meeco/sd-jwt` 1.2.4 | `exp` never enforced | `exp` appears in **0 files** across the whole dist |

D-6's TODO is the strongest single artifact in the study so far: the check is *known* to
be missing in the implementation that generates the RFC's own examples.

**Fairness rule adopted (decides MISSED-CHECK vs NO-MECHANISM):** a check that is
computable **from the token alone** (`exp`, `nbf`, `sd_hash`, `typ`, `_sd_alg`, digest
binding) needs no API surface, so failing to perform it is a **genuine defect**. A check
requiring **caller-supplied expected values** (`aud`, `nonce`, max-age) is a
**capability gap** when the API exposes no parameter for it. This is why meeco's
`aud`/`nonce` misses are excused but its `sd_hash`/`exp` misses are not — and it keeps
the taxonomy principled rather than ad hoc.

**Updated results (29 cases × 5 adapters):**

| adapter | default | adjusted |
|---|---|---|
| `@auth0/mdl` 3.0.1 | **5/5 (100%)** | **5/5 (100%)** |
| `@sd-jwt/core` 0.20.1 | 19/20 (95%) | 19/20 (95%) |
| `sd-jwt-python` 0.10.4 | 16/20 (80%) | 16/19 (84%) |
| `@meeco/sd-jwt` 1.2.4 | 13/20 (65%) | 13/17 (76%) |
| `pymdoccbor` 1.4.0 | 4/6 (67%) | 4/5 (80%) |

`@sd-jwt/core` rejected **both** new attacks, widening its lead; it remains the only
library whose single miss is a configurable default rather than a defect.
**Genuine-defect inventory: 5 → 8.** Notably `expired-credential` is a *shared* weakness
(2 of 3 SD-JWT libraries), while `@auth0/mdl` enforces the mdoc equivalent — so validity
checking is inconsistently implemented right across the ecosystem.

**Disclosure PoCs written and verified to reproduce (both exit 0):**
- `disclosure/poc_pymdoccbor_untrusted_issuer.py` — default `verify()` → `True`, and the
  forged claims `{'given_name': 'Mallory', 'family_name': 'Evil'}` are delivered to the
  caller; anchored verification correctly returns `False`.
- `disclosure/poc_sdjwt_python_unmatched_disclosure.py` — accepted, and it *asserts*
  `is_admin` is absent, so the PoC itself proves the "lenient, not forgery" severity
  wording rather than leaving it to prose.
Draft reports for all defects live in `disclosure/REPORTS.md`. **Nothing sent yet.**

### Next actions
1. DeviceResponse corpus → MD-6/MD-7 (device auth, SessionTranscript replay).
2. Remaining operators: SD-15/16 (encoding), MD-5/9/10/11 (CBOR canonicality).
3. Send disclosures after re-verifying against latest releases.
4. Docker + pinned artifact, Zenodo DOI.
5. Begin the manuscript.

## 2026-09-16 (cont.) — encoding operators, payload divergence, reproducibility

Corpus 29 → **31 cases**. Both new operators produced **negative** results, which is a
useful outcome: negatives bound what we may claim.

**Design insight — why pure encoding attacks mostly cannot exist here (SD-15 / MD-9).**
In SD-JWT every disclosure byte is covered by its `_sd` digest and every payload byte by
the issuer signature; in mdoc every IssuerSignedItem byte is covered by an MSO
`valueDigest`. So re-encoding anything (base64url padding, whitespace, alternative CBOR
integer forms, indefinite-length) merely breaks a digest or a signature and collapses
into cases we already have. **The only attackable bytes are those no digest covers**:
- a duplicate JSON key *inside a disclosure value* — digest and signature both stay valid;
- COSE **unprotected** headers — not signed at all.
Both formats therefore neutralise canonicalisation attacks structurally. That is a
positive property worth stating in the paper, not a coverage gap.

**SD-16 `disclosure_duplicate_json_key` — negative (unanimous).** A disclosure carrying
`{"city": "Berlin", "city": "Munich"}` keeps a valid digest and signature. All three
SD-JWT verifiers **accepted** and all three derived the **same** value
`address = {'city': 'Munich'}` — last-key-wins, unanimously. Labelled AMBIGUOUS (RFC 8259
permits duplicate names and leaves resolution unspecified), so it is not scored as a
defect. **Honest caveat:** all three happen to sit on last-wins JSON parsers (Python
`json`, JS `JSON.parse`); an implementation on a parser that rejects duplicates or takes
first-wins (common in Go/Rust) could still diverge. The negative is specific to this
sample — testing a Go or Rust SD-JWT library is the natural follow-up.

**MD-10 `strip_x5chain` — negative.** Clearing the COSE unprotected header (label 33,
x5chain) leaves a correctly signed MSO with no issuer certificate. **Both** mdoc
libraries reject it. Good: the one genuinely unsigned region of an mdoc is not exploitable
this way. `@auth0/mdl` **6/6 (100%)**, `pymdoccbor` **5/7 (71%) | 5/6 (83%)**.

**New: payload-divergence detection.** Decision-level agreement can hide a worse problem —
several verifiers all *accept* a credential but derive **different claim values** from it,
so two relying parties disagree about what a signed credential says. `analysis.py` now
compares payloads across every adapter that accepted a case and reports per-claim
differences. *Status: validated but its positive path is unexercised* — it ran across the
three accepting payloads of the duplicate-key case and correctly reported none. I cannot
yet claim it detects a real divergence, only that it runs and stays silent when there is
nothing to report.

**Reporting fix.** `classify()` previously returned a bare `"ambiguous"` regardless of the
decision, hiding exactly what an AMBIGUOUS case exists to reveal. It now emits
`ambig-accept` / `ambig-reject`.

**Reproducibility.** Added a `Makefile`: `make setup` (venv + npm), `make reproduce`
(regenerates every result), `make poc` (runs the disclosure PoCs), `make clean`.
`make reproduce` verified end-to-end (exit 0). Docker is deliberately **not** included
yet: it is unavailable in this environment, and shipping an untested Dockerfile would
contradict the verify-before-claiming rule used throughout this project.

**Genuine-defect inventory unchanged at 8.** Final numbers (31 cases × 5 adapters):
`@auth0/mdl` 6/6 (100%) · `@sd-jwt/core` 19/20 (95%) · `sd-jwt-python` 16/20 (80%) |
16/19 (84%) · `@meeco/sd-jwt` 13/20 (65%) | 13/17 (76%) · `pymdoccbor` 5/7 (71%) | 5/6 (83%).

### Next actions
1. DeviceResponse corpus → MD-6/MD-7 (device auth, SessionTranscript replay) — the last
   large untested rule area.
2. A Go or Rust SD-JWT implementation, to test the duplicate-key negative against a
   different JSON-parser convention (and to exercise the divergence detector's positive path).
3. Send disclosures after re-verifying against latest releases.
4. Dockerfile once a Docker host is available; Zenodo DOI.
5. Begin the manuscript — Table 1 and the methodology section are largely written here.

## 2026-09-16 (cont.) — Authlete dropped (with reasons); MD-6/MD-7 path found; draft started

**Decision: do NOT add the Authlete Java SD-JWT library as a fourth implementation.**
Two reasons, the second decisive:
1. *Tooling* — this machine has `java` and `curl` but **no Maven or Gradle**, so the jar
   and its transitive dependencies (Nimbus JOSE+JWT, Jackson, slf4j) would have to be
   fetched by hand and compiled against a hand-built classpath. Fragile, but survivable.
2. *Validity* — Authlete's `sd-jwt` is a **building-block** library: it provides
   Disclosure/SDObjectBuilder primitives and delegates JWS signature verification to
   Nimbus. Wrapping it means **I** would be writing the verification policy, so the
   measurement would report *my integration*, not the library's enforcement. That breaks
   the core premise of the study — every other adapter measures a verifier that owns its
   full validation chain.
Recording this rather than silently abandoning it: "we could not obtain a fourth
independent SD-JWT verifier that owns its validation chain" is a **limitation to state in
the paper**, not a gap to paper over. A Go or Rust implementation remains the right
fourth data point (and would test a different JSON-parser convention against the
duplicate-key negative), but neither toolchain exists here.

**MD-6/MD-7 is now unblocked.** `@auth0/mdl` exposes a genuine **`DeviceResponse`
builder** — `DeviceResponse.from(mdoc)`, `.usingSessionTranscriptForOID4VP(...)`,
`.usingPresentationDefinition(...)`, plus a device private key and signature/MAC options.
That means we can *construct* a properly device-signed response bound to a
SessionTranscript and then mutate it: wrong device key (MD-6) and a SessionTranscript
replayed from a different session (MD-7). This also brings @auth0/mdl's `DEVICE_AUTH`
assessment category into scope, which we have so far had to exclude as out-of-scope for an
issuance-artifact corpus.
*Open question before designing the corpus:* whether pyMDOC-CBOR verifies device auth at
all — if not, MD-6/MD-7 will be single-implementation coverage rather than a
cross-implementation comparison, and must be reported as such.

**Manuscript started:** `paper/draft.md` — full section skeleton populated with the real
current numbers, the eight defects, the taxonomy, the validity safeguards, negative
results, and RQ4. Explicitly marked "not submission-ready" with an outstanding-items list,
so it cannot be mistaken for finished work.

## 2026-09-16 (cont.) — MD-6 / MD-7 reached: device auth + SessionTranscript replay

The last large untested rule area is now covered. Using `@auth0/mdl`'s `DeviceResponse`
builder we construct a genuine **device-signed DeviceResponse** from our
pyMDOC-CBOR-issued mdoc (`usingPresentationDefinition` + `usingSessionTranscriptBytes` +
`authenticateWithSignature` + `sign`), then mutate it. SessionTranscripts are built in
Python (`cbor2.CBORTag(24, cbor2.dumps([None, None, "session-X"]))`) and handed to both
builder and verifier, which guarantees they match and keeps the experiment controlled.

**Gate satisfied first:** the valid response verifies with **DEVICE_AUTH 1 passed / 0
failed** and ISSUER_AUTH 5P/0F.

| case | DEVICE_AUTH | ISSUER_AUTH | failing check |
|---|---|---|---|
| valid (transcript A) | 1P / 0F ✓ | 5P / 0F | — |
| **MD-7** replay: verify against transcript B | 0P / 1F | 5P / 0F | `DEVICE_SIGNATURE_VALIDITY` |
| **MD-6** signed by a different device key | 0P / 1F | 5P / 0F | `DEVICE_SIGNATURE_VALIDITY` |

Both are **negatives** — @auth0/mdl correctly rejects a replayed presentation and a
wrong-signer presentation. ISSUER_AUTH stays 5P/0F in all three, which confirms the
mutations isolate device authentication cleanly instead of contaminating issuer checks.

**Two honest caveats, both to appear in the paper:**
1. *Single-implementation coverage.* pyMDOC-CBOR mentions `deviceAuth` in **0 source
   files** — it performs no device authentication at all, so MD-6/MD-7 cannot be a
   cross-implementation comparison. I am recording this as a **scope** property rather
   than a defect: its `verify()` targets issuer-signed documents (issuance artifacts), not
   presentations, so device auth is arguably out of its remit. (Earlier I had noted from a
   fetched README summary that it "handles deviceAuth"; the direct source grep overrides
   that — another reminder to prefer source over prose.)
2. *The two operators are not independently discriminated.* MD-6 and MD-7 both fail on the
   **same** assessment id, `DEVICE_SIGNATURE_VALIDITY`. That is cryptographically expected
   — the SessionTranscript is an input to the device signature, so a wrong session and a
   wrong signer both invalidate it — but it means we must not claim they exercise two
   distinct enforcement paths. They confirm one check rejects both attack shapes.

*Method note:* for MD-6 I generate a genuine second keypair via `jose.generateKeyPair`
rather than bit-flipping the private scalar, so the case tests a *valid-but-wrong signer*
instead of a malformed key.

**Status: now integrated into the corpus** (Table 1 upgraded 🔬 → ✅). `build_devresp.mjs`
builds the presentation artifacts and `mdoc_devresp.py` shells out to it; the auth0 adapter
forwards `session_transcript_b64`, which also switches `DEVICE_AUTH` into scope on the JS
side only for presentation artifacts. pyMDOC-CBOR skips all three via `skip_operators`.

Validated end-to-end under `make reproduce`: corpus **31 → 34 cases**, and
`mdoc/devresp-valid` → **ok-accept** satisfies the gate *in-harness* (not merely in the
probe). MD-6 and MD-7 both reject; `@auth0/mdl` rises to **8/8 (100%)**. Flagged outcomes
stay at **14** and every SD-JWT number is unchanged, confirming the new cases added no
defects and did not contaminate the rest of the suite.

*Guard that earned its keep:* `build_devresp_corpus` returns `[]` if the Node builder
fails, so the three cases would have **silently vanished** rather than erroring. I checked
the case count explicitly (34, not 31) so a silent failure could not masquerade as a pass.

## 2026-09-16 (cont.) — MD-5: a SHARED mdoc defect, and auth0's first miss

I had initially grouped MD-5 with the encoding rules and assumed it was neutralised by
construction. That was wrong: duplicating an IssuerSignedItem keeps the **bytes**, so the
MSO digest still matches and only an explicit duplicate check can catch it. Corpus
34 → **36 cases**.

| case | pymdoccbor 1.4.0 | @auth0/mdl 3.0.1 |
|---|---|---|
| **MD-5a** duplicate digestID (same item twice) | **MISSED-CHECK (accepts)** | **MISSED-CHECK (accepts)** |
| **MD-5b** conflicting digestID (same ID, different values) | reject ✓ | reject ✓ (`DATA_INTEGRITY/ATTRIBUTE_DIGEST_MATCH`) |

**FINDING — first SHARED mdoc defect, and the first defect in @auth0/mdl.** Both
independent mdoc implementations accept a credential in which the same issuer-signed item
appears twice; @auth0/mdl even reports "11 in-scope checks passed". This ends its perfect
record: **9/10 (90%)**, and pymdoccbor drops to **6/9 (67%) | 6/8 (75%)**.

*Severity is MISSED-CHECK, not forgery.* The returned payload contains the legitimate
`given_name: 'Alice'` — the duplicate carries identical bytes, so no attacker-controlled
value can surface. The risk is downstream logic that counts or enumerates disclosed
elements, not claim injection. MD-5b confirms the digest check itself is sound: as soon as
the duplicate carries a *different* value, both libraries reject it.

**Sharp RQ4 data point (an ecosystem asymmetry, not a single-library slip).** The analogous
SD-JWT rule (SD-7, duplicate disclosure) is enforced by **all three** SD-JWT libraries
("Duplicate disclosure hash …" / "Duplicate Disclosure: the same Disclosure was supplied
…"), while **neither** independent mdoc library enforces the mdoc equivalent. Duplicate
detection is thus consistently present in the JOSE stack and consistently absent in the
COSE stack — evidence across two independent implementations per format, which is far
stronger than a one-library observation.

**Defect inventory 8 → 10** (counting (library, defect) pairs): adds D-9 pyMDOC-CBOR and
D-10 @auth0/mdl, both duplicate-digestID.

*Correction logged:* the draft abstract said "eight defects across four independent
libraries"; the defects actually spanned **three** libraries at that point
(pyMDOC-CBOR, sd-jwt-python, @meeco). With @auth0/mdl now included it is genuinely four.
Fixed rather than left to read correctly by accident.

## 2026-09-16 (cont.) — auditing my own reproducibility claim

Checked whether the artifact does what `research-design.md` §9 promised. It did not.

Measured over two independent runs:
- **Decisions: 0 differing of 91** (case, adapter) pairs → every conclusion is stable.
- **Bytes: 0/36** presentations identical → nothing is byte-reproducible.

The design doc claimed a *"deterministic corpus (seeded)"* and a `manifest.lock`. Neither
exists: every run mints fresh EC keys, salts and certificates, and pinning is actually done
by `requirements.txt` + `package-lock.json`. Two ways to resolve it:
1. *Force byte-determinism* — would require overriding the RNG inside jwcrypto,
   sd-jwt-python and `cryptography`. Fragile, invasive, and a standing maintenance
   liability for a property nothing in the paper actually needs.
2. *Claim what is true and make it checkable* — chosen.

So §9 and the draft's artifact section now state plainly that the corpus is **not**
byte-reproducible while **all conclusions are**, and `make verify-stability` runs the suite
twice and diffs the decision mapping so a reviewer can verify the claim instead of
trusting it. `tools/check_stability.py` exits non-zero if any decision moves.

This is the third self-audit that changed a claim (after the mislabelled CLAIM-FORGERY and
the abstract's library count). Worth stating in the methodology: the value of a
differential harness is only as good as the honesty of what it asserts about itself. An
overclaimed reproducibility statement is exactly the kind of thing an artifact-evaluation
committee checks first.

## 2026-09-16 (cont.) — the unsigned envelope: D-11, and an adapter bug that hid it

Having twice been wrong to dismiss a rule as "neutralised by construction" (MD-5 proved
it), I re-derived which mdoc bytes are actually uncovered. Answer: the **response envelope**
around `issuerSigned` is not covered by the issuer signature. Two operators, corpus
36 → **38 cases**.

**MD-12a `duplicate-document`** — the same document twice in the envelope. Both libraries
**accept** (auth0 logs "20 in-scope checks passed", i.e. it validated both copies), and both
return identical payloads. Kept AMBIGUOUS: I cannot cite a MUST I have not read. Reported
as observed behaviour.

**MD-12b `envelope-doctype-mismatch` — a real divergence, and D-11.** The envelope
`docType` is set to `org.attacker.fake.1` while the signed MSO still says the PID doctype.
- `@auth0/mdl` **refuses**: *"The issuerAuth docType must be org.attacker.fake.1"* — it
  cross-checks envelope against signed MSO.
- `pyMDOC-CBOR` **accepts** → **D-11**, credential-type confusion: a relying party reading
  the envelope `docType` can be told it holds a different credential type than the issuer
  signed.

**Adapter bug this exposed (and why it mattered).** auth0's refusal happens *before* any
in-scope assessment is emitted, and my adapter classified "zero assessments" as **ERROR** —
so the library's **correct** behaviour was being recorded as a robustness failure. Worse,
the reason string was my own sentinel ("no in-scope assessments produced"), which hid the
real message entirely. Fixed: the JS now keeps the thrown message, and a throw carrying a
validation message is classified **REJECT**; ERROR is reserved for genuinely no signal.
Had I not chased the sentinel, I would have published auth0 as failing a case it actually
passes — and missed D-11 completely.

**Judgement call, flagged deliberately.** I upgraded MD-12b from AMBIGUOUS to **REJECT**.
I still cannot cite the ISO clause (paywalled), so the label rests on (i) the principle
that signed data outranks unsigned data and (ii) corroboration by an independent
implementation that enforces it explicitly. The case's `spec_ref` carries a BASIS NOTE
saying exactly this, so a reviewer can disagree with the label without having to reverse-
engineer my reasoning. Where I have no clause, I say so rather than inventing one.

**Table 1 staleness corrected** while reading it: SD-16 was implemented but still marked
🔜 (now ✅); SD-15, MD-9 and MD-11 were marked "planned" when I had actually concluded they
are neutralised by digest/signature coverage — now marked *n/a* with the reason, matching
the SD-8 treatment. MD-10 is ✅ via `strip_x5chain`.

**Updated numbers (38 cases × 5 adapters), defect inventory 10 → 11:**

| adapter | default | adjusted |
|---|---|---|
| `@sd-jwt/core` 0.20.1 | 19/20 (95%) | 19/20 (95%) |
| `@auth0/mdl` 3.0.1 | **10/11 (91%)** | 10/11 (91%) |
| `sd-jwt-python` 0.10.4 | 16/20 (80%) | 16/19 (84%) |
| `@meeco/sd-jwt` 1.2.4 | 13/20 (65%) | 13/17 (76%) |
| `pymdoccbor` 1.4.0 | 6/10 (60%) | 6/9 (67%) |

Side-effect check: flagged outcomes 14 → 17, accounted for exactly by duplicate-digestID
(×2 libraries) and envelope-docType (×1). No other case moved, so the adapter
reclassification changed only what it was meant to.

## 2026-09-16 (cont.) — SD-18: measuring a claim I had only reasoned about

In draft §7.5 I had written that "SD-JWT-VC has no comparable duplicated-unsigned surface"
— asserted from structure, never measured. That is exactly the kind of claim this project
exists to distrust, so I tested it. Corpus 38 → **39 cases**.

First I checked whether a credential-type check is even offered. It is not, anywhere:
`@sd-jwt/core`'s `VerifierOptions` has ten fields and none concerns type (`requiredClaimKeys`
can force `vct` to be *present*, never constrain its *value*); `@meeco/sd-jwt` mentions
`vct` in **0 files**; `sd-jwt-python` has no `vct` handling. Under the fairness rule this is
a **capability gap**, not a defect — choosing an acceptable credential type needs a
caller-supplied value, exactly like `aud`/`nonce`. All three adapters annotate it
`no-mechanism`.

**Result:** a validly-signed credential asserting `vct: "urn:attacker:fake:1"` is
**accepted by all three** SD-JWT libraries, which surface `vct` in the returned payload for
the caller to inspect. Classified NO-MECHANISM ×3.

**What this settles for RQ4.** The two formats fail differently on credential type:
- **mdoc** duplicates `docType` into an *unsigned* envelope, enabling the D-11
  contradiction — signed and unsigned copies disagree and one library trusts the wrong one.
- **SD-JWT-VC** keeps `vct` under the issuer signature, so that contradiction is
  structurally impossible; the residual risk is different in kind — **no library enforces
  the type at all**, uniformly delegating it to the relying party.
So the §7.5 sentence was directionally right but incomplete: the absence of an unsigned
duplicate is not the absence of a type-confusion risk, it just relocates it from
"verifier trusts the wrong copy" to "verifier checks nothing". Draft updated to say the
measured thing rather than the reasoned one.

**Taxonomy behaved correctly, and confirmed a distinction worth keeping.** Adding one
MUST-REJECT case that every library structurally cannot check moved the **default-config**
denominators (16/21, 19/21, 13/21) while leaving **mechanism-adjusted** untouched
(16/19, 19/20, 13/17). That invariance is precisely why two columns exist: a library is not
penalised in the adjusted figure for lacking an API nobody offers. (My own prediction that
denominators would be "unchanged" was imprecise — only the adjusted column is invariant.)

Side-effect check: mdoc flagged entries still 5; flagged total 17 → 20, accounted for
exactly by the three new NO-MECHANISM entries.
