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

### Next actions
1. Triangulate SD-JWT leniency with a 3rd implementation (Authlete Java).
2. Add a 2nd **mdoc** implementation (e.g. `animo/mdoc` TS) — are #4/#5 library-specific
   or ecosystem-wide? This is the highest-value next step for the mdoc half.
3. Remaining operators: SD-8/12/15/16/17; MD-5/6/7/9/10/11 (esp. MD-6/MD-7 device auth +
   SessionTranscript replay, and MD-9 CBOR canonicality).
4. Docker + pinned reproducible artifact.
