# Differential Security Analysis of EU Digital Identity Credential Libraries

Research project: to our knowledge, the first systematic differential and adversarial
security evaluation of open-source libraries implementing the two EU Digital Identity
Wallet (eIDAS 2.0) credential formats — SD-JWT-VC (JSON/JOSE) and ISO/IEC 18013-5 mdoc
(CBOR/COSE). The accompanying preprint is `paper/main.pdf` (source `paper/main.tex`).

We generate a corpus of valid and adversarial credential presentations, run each through
multiple independent library verifiers, and measure (a) cross-implementation agreement,
(b) per-library **validation-strictness**, (c) **silent-accept** security findings, and
(d) a novel **JOSE-vs-COSE** robustness comparison.

- Full design & 3-month plan: [`research-design.md`](research-design.md)
- Rule systematization (Table 1): [`paper/validation-rules.md`](paper/validation-rules.md)
- Running record of findings: [`lab-notebook.md`](lab-notebook.md)

## Constraints
₹0 research: free/OSS, public data, local compute only. No paid APIs/LLM tokens/cloud/
commercial tools/paid datasets. (AI, if any, runs locally and is never load-bearing.)

## Setup (₹0, local)
```bash
make setup        # Python venv + Node deps + Rust adapters (cargo build --locked)
```

## Reproduce every result
```bash
make reproduce         # regenerates results/cases.json and results/results.json
make verify-stability  # runs suite twice; compares decisions + impact classes
```

Two senses of reproducibility, reported separately because only one of them holds:
the corpus is **not byte-reproducible** (each run mints fresh keys, salts and
certificates — 0/40 presentations identical between runs), while every **conclusion** is
(0 differing decisions *and* 0 differing impact classifications across all 122
case×adapter pairs). `make verify-stability` lets you
check the second claim rather than take it on trust.
Outputs a per-case × per-adapter decision table, validation-strictness scores, flagged
outcomes (silent-accepts / crashes / over-strict), and writes `results/*.json`.

## Layout
```
harness/
  model.py                     # TestCase, Expectation(oracle), AdapterResult, Decision
  adapters/base.py             # Adapter contract (verify never raises; crashes -> ERROR)
  adapters/sdjwt_python_adapter.py   # real adapter: OpenWallet sd-jwt (Python)
  corpus/sdjwt_baseline.py     # valid SD-JWT-VC baseline (SHOULD-ACCEPT seed)
  corpus/sdjwt_mutations.py    # adversarial mutation operators (MUST-REJECT)
  runner.py                    # orchestrator: cases x adapters
  analysis.py                  # metrics + report
run_demo.py                    # end-to-end entry point
paper/                         # Table 1, outline, manuscript
results/                       # generated (gitignored)
```

## Status
Both formats live. **40 cases × 7 real library adapters** (3 SD-JWT-VC + 4 mdoc) spanning
**six independent code lineages** (provenance-checked — a derivative is excluded from
agreement statistics, and `@owf/mdoc` is not counted as independent confirmation of its
`@auth0/mdl` ancestor). Coverage spans issuance artifacts *and* device-signed presentations
(device authentication + SessionTranscript replay).

| Adapter | Format | Default config | Mechanism-adjusted |
|---|---|---|---|
| `@auth0/mdl` 3.0.1 (Node) | ISO mdoc | **10/10 (100%)** | **10/10 (100%)** |
| `@sd-jwt/core` 0.20.1 (Node) | SD-JWT-VC | 19/21 (90%) | **19/19 (100%)** |
| `@owf/mdoc` 0.7.0 (Node) | ISO mdoc | 7/8 (88%) | 7/8 (88%) |
| `sd-jwt-python` 0.10.4 | SD-JWT-VC | 16/21 (76%) | 16/19 (84%) |
| `pymdoccbor` 1.4.0 | ISO mdoc | 6/9 (67%) | 6/8 (75%) |
| `@meeco/sd-jwt` 1.2.4 (Node) | SD-JWT-VC | 13/21 (62%) | 13/17 (76%) |
| `isomdl` 0.2.0 (Rust) | ISO mdoc | 2/6 (33%) | 2/6 (33%) |

Both columns are computed from the archived run artifacts, not hand-maintained. AMBIGUOUS
cases (4 of 40) are reported but never scored, which is why the duplicate-`digestID` case
counts against nobody once reclassified as a specification gap; operators an API cannot
express are skipped rather than failed.

**No SD-JWT library enforces credential type:** all three accept a validly-signed
credential asserting an unexpected `vct`, and none offers an expected-`vct` parameter — a
uniform capability gap, which is why every default-config score drops while the
mechanism-adjusted scores hold.

Configurations an API cannot express are *skipped*, not scored: `@auth0/mdl` cannot
construct a verifier without trust anchors, so the anchor-less case is unrepresentable
for it — which is itself the point (see RQ4 below).

Outcomes are diagnosed, not just scored — **CLAIM-FORGERY** (attacker content reached the
payload) › **MISSED-CHECK** (genuine defect) › **DEFAULT-OFF** (insecure default) ›
**NO-MECHANISM** (the API cannot express the check). *Default config* is what a user gets
out of the box; *mechanism-adjusted* excludes checks the API cannot perform, so libraries
with different surface areas are comparable. Realized impact outranks cause: a
`default-off` case still counts as CLAIM-FORGERY if forged claims actually got through.

**Genuine defects (12) across five libraries:** `pymdoccbor` untrusted-issuer (forgery),
MSO validity, unsigned-envelope `docType` (credential-type confusion); `sd-jwt-python`
forge-/unmatched-disclosure without KB, and `exp` (the omission is acknowledged by a
`TODO` on the verification path); `@meeco/sd-jwt` KB `typ`, unregistered `_sd_alg`, KB `sd_hash`,
and `exp`; `@owf/mdoc` unsigned-envelope `docType`; `isomdl` **no value-digest binding at
all** (forgery) and MSO validity. IDs count (library, defect) pairs and are retired in
place, never renumbered.

Four IDs (D-9/D-10/D-12/D-14, duplicate `digestID`) were **withdrawn during review**:
accepting a byte-identical duplicate appears *conformant* (no uniqueness requirement was
found in three public reproductions of ISO 18013-5 §9.3), so it is a candidate
specification gap, not a library defect. `@auth0/mdl` therefore ends with **no defects at
all**, rejecting all 10 applicable cases in the corpus — bounded by its archived status and
by the anchor-less configuration it cannot represent.

**Two of the twelve are CLAIM-FORGERY** — attacker content reaches the relying party:
`pymdoccbor`'s untrusted-issuer default, and `isomdl` 0.2.0, whose released crate performs
no value-digest binding, so altered element values and elements that were never issued all
verify and are surfaced to the relying party. Upstream fixed this in `main`
(commits "Fix digest verification" / "Fix MSO validity period verification") but **has
never published a release** — `cargo add isomdl` still yields the vulnerable code.

Duplicate detection is the sharpest cross-format result, and it is a candidate
**specification** finding rather than an implementation one. RFC 9901 §4.1 forbids the same
digest value from appearing more than once (enforced at §7.1 step 4), and **all three**
SD-JWT libraries enforce it. No equivalent requirement was found in three independent public
reproductions of ISO 18013-5's §9.3 validation procedure — the standard is paywalled and
was not consulted directly — a byte-identical duplicate *satisfies* its step 3, and, **as
measured, no mdoc implementation enforced one** across **three independent lineages**
(pyMDOC-CBOR; the `@auth0/mdl`→`@owf/mdoc` line; SpruceID's Rust `isomdl`), in three
languages, by three teams.

**Dated 2026-09-16:** `@owf/mdoc` 0.8.0, published during the study, now rejects the
duplicate — so one lineage enforces it in its current release. It was added *voluntarily*,
since ISO still requires nothing, which is evidence that implementers recognise the gap
rather than a refutation of it. The check keys on `elementIdentifier`, not `digestID`.

That uniformity tracks the specification, not the codebase, which is what distinguishes a
spec gap from a coding slip: `isomdl` accepts the duplicate even at a pinned `main` commit
that is otherwise strict, correctly rejecting forged values, injected elements, conflicting
`digestID`s and expired MSOs. Its digest verification looks each item up by `digestID`
and keeps no consumed-ID set. The CDDL corroborates the mechanism: `DigestIDs` is a **map**
on the MSO side, so uniqueness holds there structurally, while the presented side is an
**array**, permitting repeats exactly where verification must decide.

A check computable **from the token alone** (`exp`, `sd_hash`, `typ`, `_sd_alg`, digests)
needs no API surface, so skipping it is a defect; a check needing **caller-supplied**
values (`aud`, `nonce`, max-age) is a capability gap when unparameterised. That rule is
what separates the two columns above.

Advisories and runnable PoCs are **withheld from public releases** while coordinated
disclosure is ongoing (see Ethics). Six reports are routed by each project's own published
security policy. **Three were sent on 2026-09-17** — `isomdl` (embargo expires
**2026-10-17**), `@meeco/sd-jwt` and `@owf/mdoc` (90 days from acknowledgement, ~late
December 2026). Three remain pending: two filed as private GitHub Security Advisories
(pyMDOC-CBOR, sd-jwt-python), and the specification-gap submissions to the EUDI ARF and
OpenID HAIP. **No public write-up before the latest embargo expires.**

Findings (details, evidence and severities in [`lab-notebook.md`](lab-notebook.md)):
1. *Method:* key binding masks the `_sd` digest path → the corpus needs KB-absent variants.
2. **Divergence (triangulated):** `sd-jwt-python` silently drops unreferenced disclosures
   when no KB is present; **both** `@sd-jwt/core` and the independent `@meeco/sd-jwt`
   reject them (RFC 9901 §7) → a lone outlier, 1 of 3. MISSED-CHECK: lenient parsing, *not*
   claim forgery (the content oracle confirms no attacker value enters the payload).
3. **Shared:** no SD-JWT library enforces KB-JWT `iat` freshness by default.
4. **CLAIM-FORGERY:** `pymdoccbor` does no trust-anchor validation by default — a
   self-signed attacker issuer's forged claims verify *and reach the payload*. Opt-in fix:
   trust anchors explicitly. `@auth0/mdl` rejects the same credential → library-specific.
5. `pymdoccbor` never checks MSO `validityInfo` (a credential expired in 2021 verifies);
   `@auth0/mdl` fails it on `MSO_VALIDITY_AT_VERIFICATION_TIME` → library-specific.
6. `@meeco/sd-jwt` never enforces KB `typ` (the `kb+jwt` constant is defined but unused in
   the verify path) and offers no `aud`/`nonce` matching at all.

*RQ4:* SD-JWT-VC forces out-of-band issuer trust; mdoc carries the DS certificate in-band,
admitting a failure mode the JOSE design cannot have — but a mandatory-anchor API closes
it. **The format enables the failure mode; the API design decides whether it occurs.**

Next: coordinated disclosure is under way — 12 defects across five libraries, six reports
routed by each project's own published policy, **three sent on 2026-09-17** and three
pending. Two are claim-forgery, and one (`isomdl` D-15) is a
published crate whose fix exists upstream but has never been released. The
duplicate-`digestID` asymmetry is reported as a **specification gap**: ISO/IEC JTC1/SC17/WG10
is not reachable by an individual, so it is routed instead to the two venues that
normatively reference ISO 18013-5 — the EUDI ARF (via the Commission's vulnerability
disclosure policy, whose scope names the ARF) and OpenID HAIP. Also outstanding: a fourth
independent SD-JWT verifier; Docker; Zenodo DOI.

## Ethics
All targets are open-source and tested locally. Confirmed vulnerabilities go through
coordinated disclosure before public release.
