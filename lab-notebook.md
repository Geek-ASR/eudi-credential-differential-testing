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
1. Add KB-absent baseline + re-run SD-5/SD-6 there (isolate the `_sd` digest path).
2. Add adapters for other implementations — start with a Node/TS SD-JWT lib (Node is
   available locally) → first real cross-implementation divergence.
3. Implement SD-3, SD-4, SD-12, SD-13, SD-15/16 operators (alg confusion, `_sd_alg`,
   sd_hash tamper, cnf/key swap, encoding tricks).
4. Stand up Docker so rust/java/go adapters + a pinned reproducible artifact work.
5. Begin mdoc track (pyMDOC-CBOR adapter + MD-* operators).
