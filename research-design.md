# Research Design — Differential & Adversarial Security Testing of EUDI Credential-Format Libraries (SD-JWT-VC + ISO mdoc)

**Status:** Active design (Day 1). Decided topic. Guides the whole project.
**Constraints:** ₹0 research (free/OSS, local, public data). Timeline: ~3 months to submittable draft. Stack: Python orchestration + per-library Docker shims. Target: fast Scopus journal (see venue/APC note in the chat + §12).
**Quality bar:** top-tier, artifact-backed, reproducible, likely-real-CVEs. Not an average paper.

---

## 0. One-paragraph pitch (the elevator version)

The EU Digital Identity Wallet (eIDAS 2.0) will put verifiable credentials on hundreds of millions of phones in 2026, secured by two formats — **SD-JWT-VC** (JSON/JOSE) and **ISO/IEC 18013-5 mdoc** (CBOR/COSE). Their security rests entirely on **verifiers** enforcing dozens of subtle validation rules. We present the **first systematic differential and adversarial security evaluation of the open-source libraries that implement these formats.** We build a reproducible, containerised differential-testing harness and a purpose-built adversarial credential corpus that encodes format-specific attacks (forged/omitted/duplicated disclosures, decoy-digest confusion, key-binding bypass, `_sd_alg`/COSE-`alg` downgrade, mdoc session-transcript replay, non-canonical CBOR). We measure cross-implementation agreement, define a validation-strictness metric, and contrast the robustness of the JOSE stack against the COSE stack. We expect to surface concrete, exploitable divergences (accepted forged/replayed/over-disclosed credentials) and feed fixes back to the ecosystem via coordinated disclosure.

---

## 1. Problem statement & motivation

- **High stakes, imminent deployment.** eIDAS 2.0 obliges EU member states to offer wallets in 2026; SD-JWT-VC and mdoc are the mandated credential formats (CIR (EU) 2026/1731). A verifier bug that accepts a forged or replayed credential is an identity-fraud primitive at population scale.
- **Security lives in the verifier, and the rules are subtle.** Both formats push almost all security-critical logic into validation: digest checking, holder/key binding, algorithm policy, freshness, canonical encoding, trust-anchor/cert-chain checks. RFC 9901 itself warns that "a naive Verifier that extracts claim values without checking the hashes is vulnerable."
- **The libraries are young and unaudited-as-a-group.** Many independent implementations exist across 6+ languages; none has been subjected to a *cross-implementation adversarial* study.
- **Conformance ≠ security.** The OpenID Foundation's HAIP conformance suite explicitly states the credential formats are "not exhaustively tested, and implementers must test other requirements … themselves." That is precisely the gap we fill.

---

## 2. Research questions

- **RQ1 (Agreement).** Given identical inputs, do independent SD-JWT-VC and mdoc verifier implementations agree on accept/reject decisions across a corpus of valid and adversarial credentials? How large is the disagreement, and on which rule classes?
- **RQ2 (Security divergence).** Which disagreements are *security-relevant* — i.e., at least one conformant verifier **accepts** a credential that MUST be rejected (forged, replayed, over-disclosed, wrong-holder, downgraded, malformed)? Are any independently exploitable?
- **RQ3 (Rule coverage).** How completely does each implementation enforce the union of security-relevant validation rules distilled from RFC 9901 / SD-JWT-VC / ISO 18013-5 / COSE? (→ a validation-strictness score per library.)
- **RQ4 (JOSE vs COSE).** Is one securing stack (JSON/JOSE for SD-JWT-VC vs CBOR/COSE for mdoc) systematically more robust than the other, and why (spec clarity, library maturity, encoding malleability)?
- **RQ5 (Root causes & guidance).** What are the recurring root causes of insecure acceptance, and what concrete spec/implementation guidance follows?

These five map cleanly onto a paper's contributions and figures. RQ1–RQ2 are the headline; RQ3 is the metric; RQ4 is the novel comparative angle; RQ5 is the impact.

---

## 3. Threat model

- **Adversary:** a malicious **holder/presenter** (and, for some cases, a malicious issuer or a network MITM re-presenter). The adversary can craft arbitrary credential/presentation bytes and choose which verifier to target.
- **Goal:** cause a conformant verifier to **accept** a presentation it should reject — accept forged claim values, replay a presentation across sessions/verifiers, disclose claims the issuer did not authorize, present someone else's credential (holder-binding bypass), or exploit encoding malleability.
- **Trust assumptions:** verifier possesses correct issuer trust anchors / IACA roots; cryptographic primitives (SHA-256, ECDSA/EdDSA) are sound. We attack **protocol-level validation logic in the libraries**, not the primitives.
- **Out of scope:** wallet-app device security (secure element, biometrics), the transport/presentation protocol wire security beyond what the library validates, and side-channels. (These are separate, already-active research lines — keeps our contribution sharp.)

---

## 4. Background & attack surface (the checklist we build the corpus from)

We will distill a **canonical checklist of security-relevant validation rules** from the specs; this checklist is itself a contribution (systematization). Draft rule families:

### SD-JWT-VC (JSON/JOSE)
1. **Issuer signature** valid; `alg` from a server-side allow-list (reject `none`; reject RS↔HS confusion; reject unexpected alg).
2. **`_sd_alg`** is a registered, strong hash (reject `none`, unknown, or weak e.g. sha-1).
3. **Disclosure→digest binding:** every presented Disclosure's digest MUST appear in `_sd` (or array `...` position); every `_sd` digest resolves to at most one Disclosure; recompute digests, don't trust values.
4. **Unmatched/duplicate/decoy handling:** reject Disclosures whose digest isn't referenced; handle decoy digests without leaking; reject duplicate digests.
5. **No disclosure of non-disclosable / always-present claims;** no duplicate claim names between plaintext and disclosed.
6. **Key Binding JWT (when required):** present; `typ: kb+jwt`; signed by the key in `cnf`; correct `aud`, fresh `nonce`, correct `sd_hash` over the presented SD-JWT, acceptable `iat` window.
7. **`cnf`/holder key** cannot be substituted; `vct`/`typ` header (`dc+sd-jwt`) not confusable.
8. **Encoding:** canonical base64url (reject padding/whitespace tricks); JSON duplicate-key handling in Disclosures; salt entropy/length.
9. **Validity/status:** `exp`/`nbf`; status-list handling if implemented.

### ISO mdoc (CBOR/COSE)
1. **MSO signature** (COSE_Sign1) valid; `alg` allow-list; issuer `x5chain` validates to an IACA trust anchor.
2. **`ValidityInfo`** (signed/validFrom/validUntil) enforced; not-yet-valid / expired rejected.
3. **`valueDigests` binding:** each `IssuerSignedItem` digest matches the MSO for its `digestID`/namespace; recompute; reject digestID reuse/mismatch.
4. **DeviceAuth:** `DeviceSignature` or `DeviceMac` verifies against the MSO device key; **`SessionTranscript`** binds the response to *this* session (reject cross-session/cross-verifier replay).
5. **Namespace/dataElement** integrity; reject tampered/added elements not covered by MSO.
6. **CBOR canonicality / non-malleability:** reject non-canonical encodings, duplicate map keys, unexpected indefinite-length, oversized/OOB integers (cf. EverCBOR non-malleability; CBOR parser-overflow class).
7. **COSE header** confusion (protected vs unprotected), `alg` mismatch.

Each rule → one or more **mutation operators** producing MUST-REJECT test cases; a valid baseline produces SHOULD-ACCEPT cases; genuinely spec-ambiguous cases are labelled AMBIGUOUS and reported separately (spec-ambiguity findings are also publishable).

---

## 5. Related work & the precise gap (with citations to hold)

- **Differential testing that finds real bugs — the method lineage we inherit:** Frankencerts (Oakland'14), NEZHA, transcert (TOSEM'22), **ARMOR** (IEEE S&P'24, formally-verified X.509 chain validation), HTTP Garden (differential fuzzing of HTTP/1.1, 2024), ParsEval (X.509 parsing, 2024), Cryptofuzz/Cryptofuzz++ (ICISC'24). **We apply this proven method to a target it has never been applied to: VC credential formats.**
- **Crypto-library differential testing that skipped our target:** `Chai` (arXiv 2606.26933) explicitly covers **X.509, JWT, SAML — not SD-JWT/mdoc.**
- **CBOR/COSE formal parsing:** `EverCBOR` (CCS'25) verifies low-level CBOR/CDDL/COSE parsing incl. non-malleability — **not** the mdoc application semantics (session transcript, device auth, digest binding).
- **Protocol formal analysis (adjacent, not us):** OID4VP/OID4VCI Tamarin/WIM analyses (Stuttgart/ETH, 2025) analyze the *protocol* and largely found it sound; they don't test implementations.
- **Conformance (adjacent, not us):** OpenID HAIP conformance suite tests interop, and states formats are "not exhaustively tested."
- **Generic JWT alg-confusion:** saturated; but SD-JWT's KB-JWT / `_sd_alg` / `typ` surface and mdoc's COSE surface are **new** and uncovered.

**Gap sentence for the paper:** *"Despite imminent population-scale deployment, no prior work systematically evaluates whether independent SD-JWT-VC and mdoc library verifiers agree on, and correctly enforce, the security-critical validation rules — nor compares the robustness of the JOSE and COSE securing stacks. We close this gap."*

---

## 6. Methodology — the differential-testing framework

### 6.1 Architecture (Python-primary + Docker shims)
```
           ┌─────────────────────────────────────────────┐
           │  Orchestrator (Python)                        │
           │  • loads corpus + oracle labels               │
           │  • fans out each test case to every adapter   │
           │  • collects {accept|reject|error, detail}     │
           │  • computes agreement/strictness/metrics      │
           └───────────────┬───────────────────────────────┘
                           │ uniform JSON-over-stdio / tiny HTTP
     ┌──────────┬──────────┼───────────┬───────────┬──────────┐
     ▼          ▼          ▼           ▼           ▼          ▼
 adapter:    adapter:   adapter:    adapter:    adapter:   adapter:
 py-sdjwt    rust-sdjwt java-authlete ts-sdjwt  kotlin    go-mdoc ...
 (Docker)    (Docker)    (Docker)    (Docker)   (Docker)   (Docker)
```
- **Adapter contract (the key abstraction):** every library is wrapped in a container exposing one operation set: `verify(presentation_bytes, params) -> {decision: accept|reject|error, reason, raw}`. Also `issue()`/`present()` where the library supports it (to generate valid baselines and to enable issuer/holder-side mutations). Language disappears behind this contract → you only write Python + thin wrappers.
- **Determinism & pinning:** each adapter pins an exact library version + commit; images are archived; a `manifest.lock` records versions for reproducibility.

### 6.2 Corpus generation
- **Seed:** valid credentials generated by each library (and from RFC 9901 appendix vectors; for mdoc, from open-lib vectors + EUDI reference data — see ₹0 caveat §11).
- **Mutation operators:** one module per rule family (§4), each emitting labelled cases. Deterministic seeds; every case carries `{id, format, rule_family, operator, expected: accept|reject|ambiguous, rationale, spec_ref}`.
- **Cross-generation:** feed library A's issued credential to library B's verifier (catches issuer/verifier interop-security bugs).

### 6.3 Oracle & labelling
- Ground truth from the checklist (§4), each label tied to a **spec citation**. AMBIGUOUS cases are adjudicated and reported separately (potential spec-defect findings).
- **Definitions:**
  - *Silent-accept* = a MUST-REJECT case a verifier ACCEPTS → **security finding**.
  - *Disagreement* = ≥1 accept and ≥1 reject on the same input across libraries.
  - *Over-strict* = a SHOULD-ACCEPT case rejected (interoperability bug; less severe but reportable).

### 6.4 Metrics (RQ3/RQ4)
- **Validation-strictness score** per library = (# MUST-REJECT correctly rejected) / (total MUST-REJECT).
- **Pairwise agreement** = Cohen's κ / Jaccard over accept-sets; a clustered heatmap is a headline figure.
- **Silent-accept rate per attack class** (the security bar chart).
- **Rule-coverage matrix** (libraries × rule families) — the systematization figure.
- **JOSE-vs-COSE aggregate** comparison with statistical treatment (bootstrapped CIs).

### 6.5 Exploitability confirmation
For each security finding, build a minimal end-to-end demonstration in the lab (issuer→malicious holder→victim verifier) and classify impact (forgery / replay / over-disclosure / holder-binding bypass). This is what elevates the paper from "differences" to "vulnerabilities."

---

## 7. Implementations under test (initial list — verify maintenance in Week 1)

**SD-JWT / SD-JWT-VC:** `openwallet-foundation-labs/sd-jwt-python` (Apache-2.0; issuer/holder/verifier + KB), `openwallet-foundation-labs/sd-jwt-rust`, Authlete `sd-jwt` (Java), walt.id `waltid-sd-jwt`, `sd-jwt-ts`/`sdjwt.js`, IDunion `SD-JWT-Kotlin`. (Existing rust↔python interop tool = a proven generate-and-compare base to repurpose.)
**mdoc (ISO 18013-5):** `animo/mdoc` (TS), `gmb-eudi/go-mdoc`, `georgepadayatti/mdoc` (Go), `walt-id/waltid-mdoc` (Kotlin), `IdentityPython/pyMDOC-CBOR`, `bartolkaruza/mdoc-web-verifier`, EUDI iOS security lib (reference for rules).

Target ≥5 SD-JWT-VC verifiers and ≥4 mdoc verifiers for statistically meaningful cross-comparison. Drop any that are unmaintained/unbuildable (note that as an ecosystem-health finding).

---

## 8. Expected contributions (what the paper claims)

1. **First differential + adversarial security study** of EUDI credential-format libraries (SD-JWT-VC and mdoc).
2. **A reusable open artifact:** the containerised harness + the labelled adversarial corpus + oracle (Zenodo DOI + GitHub) — a magnet for citations and an artifact-evaluation badge.
3. **A systematization** of security-relevant validation rules for both formats (the checklist) — useful to implementers and standards bodies.
4. **Quantitative results:** agreement matrices, per-library validation-strictness scores, silent-accept rates per attack class, and the **JOSE-vs-COSE robustness comparison** (novel).
5. **Concrete vulnerabilities** with coordinated disclosure (expected), plus **spec-ambiguity findings** fed to IETF/ISO/OpenWallet.
6. **Actionable guidance** for verifier implementers and profile authors (HAIP/eIDAS ARF).

---

## 9. Reproducibility plan (a differentiator for reviewers)
*Updated to match what the implementation actually does — the original plan overclaimed.*
- `make reproduce` regenerates every result from scratch; `make poc` runs the disclosure
  proofs-of-concept; `make setup` builds the environment.
- **Versions are pinned by `requirements.txt` (Python) and `package-lock.json` (Node).**
  The originally planned `manifest.lock` was never created and is not needed — those two
  files already serve that purpose.
- **The corpus is NOT byte-reproducible, and we do not claim it is.** Every run mints
  fresh EC keys, salts and certificates, so all 40 presentations differ between runs
  (measured: 0/40 byte-identical). Forcing byte-determinism would mean overriding the RNG
  inside jwcrypto, sd-jwt-python and `cryptography`, which is fragile and would itself
  become a maintenance liability.
- **What is reproducible is every conclusion.** `make verify-stability` runs the suite
  twice and compares the (case, adapter) → decision mapping **and the (case, adapter) →
  severity-classification mapping**; measured **0 differing decisions and 0 differing
  classifications of 122 pairs**. Reviewers can confirm this rather than take it on trust.
- **What that check does NOT certify — decision-stability is not classification-stability.**
  `tools/check_stability.py` compares accept/reject *decisions* only. A mutation operator
  that targets an element by list position while the case's content oracle names a specific
  claim can therefore produce a stable decision but an unstable **severity label**,
  oscillating between CLAIM-FORGERY and MISSED-CHECK as issuance reorders elements. This
  happened: `forge_data_element` mutated `items[0]`, and the check still reported 0/118
  differing. It stayed hidden because every other mdoc library rejects that input and so
  returns no payload to assert on. Fixed by targeting the element by name; recorded here
  because it bounds what the reproducibility claim covers. Closing it properly requires
  the stability check to compare *classifications*, not just decisions.
- Raw per-case results are shipped as data (`results/cases.json`, `results/results.json`).
- **Not yet done:** Dockerfile (no Docker host available during development; an untested
  container file would contradict the verify-before-claiming rule used throughout) and the
  archived Zenodo snapshot.

## 10. Ethics & responsible disclosure
- All targets are open-source; we test our own deployments locally — no third-party systems touched.
- **Coordinated disclosure:** private reports to each maintainer, standard embargo (e.g., 90 days) before public release / camera-ready; request CVEs where warranted. A real CVE is a powerful admissions/CV signal.
- We report defensively (how to fix), not as weaponised exploits.

## 11. Limitations & threats to validity (write these honestly)
- **Library selection bias:** we cover open-source libraries; closed wallet SDKs are out of scope. Mitigate by covering the dominant OSS set and stating it.
- **Oracle correctness:** our labels encode *our reading* of the specs; AMBIGUOUS cases are separated and adjudicated with citations.
- **₹0 caveat (mdoc):** ISO/IEC 18013-5 Annex D normative vectors are paywalled. We do **not** buy the standard; a differential study compares implementations against each other + public EUDI reference data + free drafts/ETSI TR 119 476. State explicitly: "we did not have access to the paywalled ISO Annex D vectors." This is methodologically fine (the study measures cross-implementation disagreement, not paywalled-conformance).
- **Construct validity:** "accept/reject" is adapter-normalised; we document each library's native decision surface to avoid mislabelling errors as accepts.
- **Version drift:** results are pinned to specific versions/dates.

## 12. Paper structure (targeting a fast, broad Scopus journal)
1. Introduction (stakes, gap, contributions, RQs).
2. Background (SD-JWT-VC, mdoc, JOSE/COSE, EUDI/eIDAS context).
3. Threat model.
4. Systematization of validation rules (the checklist) — Table 1.
5. Methodology: harness architecture, adapter contract, corpus, oracle, metrics.
6. Implementations under test + experimental setup.
7. Results: RQ1 agreement (heatmap), RQ2 security findings (case studies), RQ3 strictness scores, RQ4 JOSE-vs-COSE.
8. Root-cause analysis & guidance (RQ5).
9. Responsible disclosure & ecosystem impact.
10. Related work; Limitations; Conclusion.
11. Artifact availability.
> Note: this structure also fits *Computers & Security* / *IJIS* without change — keeps our venue options open (see APC flag).

## 13. Three-month plan (milestones)
- **Weeks 1–2 — Foundations.** Freeze scope; verify library maintenance/buildability; write the validation-rule checklist (§4) with spec citations; define adapter contract; stand up 2 SD-JWT adapters (python, rust) + orchestrator skeleton; reproduce a valid baseline end-to-end. *Deliverable: working 2-library differential on valid cases.*
- **Weeks 3–5 — SD-JWT-VC depth.** All SD-JWT-VC adapters; full SD-JWT mutation operators; first agreement matrix + strictness scores; triage first divergences. *Deliverable: SD-JWT results + first suspected findings.*
- **Weeks 6–8 — mdoc extension.** mdoc adapters; CBOR/COSE mutation operators; mdoc results; JOSE-vs-COSE comparison. *Deliverable: full cross-format dataset.*
- **Week 9 — Exploitability + disclosure.** Build end-to-end demos for confirmed findings; send coordinated-disclosure reports. *Deliverable: confirmed vulnerability list + reports sent.*
- **Weeks 10–11 — Writing.** Draft all sections; generate all figures via `make`; finalize artifact + Zenodo. *Deliverable: complete draft + artifact.*
- **Week 12 — Polish & internal review.** Tighten claims, limitations, related work; proofread; prep submission. *Deliverable: submittable manuscript.*

## 14. Risk register
- *No exploitable bugs found* → pivot headline to the measurement + systematization + JOSE-vs-COSE result (still publishable). Low likelihood given ecosystem youth.
- *Library won't build/maintain gap* → report as ecosystem-health finding; drop from active set; keep ≥5/≥4 minimum.
- *Scope creep into protocol/wallet-app security* → hard boundary in §3; those are explicitly out of scope.
- *mdoc CBOR/COSE learning curve* → sequenced last; SD-JWT-VC alone is a complete paper if mdoc slips.
- *Disclosure embargo vs deadline* → start disclosure by Week 9; frame timeline accordingly.

## 15. Immediate next steps (Week 1, concrete)
1. Approve/adjust this design.
2. I scaffold the repo: `harness/` (orchestrator, adapters, corpus, oracle, analysis), `docker/`, `paper/`, `README`, `manifest.lock`, `make reproduce`.
3. Verify the SD-JWT-VC + mdoc library list (maintenance, license, build) — I can check each repo.
4. Draft the validation-rule checklist (Table 1) with spec citations.
5. Implement the adapter contract + the first two SD-JWT adapters (python, rust) + a "valid baseline" end-to-end test.

---

### Working titles (pick/iterate later)
- *"Do Wallets Agree? A Differential Security Analysis of EU Digital Identity Credential-Format Libraries."*
- *"Trust, but Verify the Verifier: Adversarial Testing of SD-JWT-VC and ISO mdoc Implementations."*
- *"One Credential, Many Verdicts: Measuring Validation Divergence in EUDI Credential Libraries."*
