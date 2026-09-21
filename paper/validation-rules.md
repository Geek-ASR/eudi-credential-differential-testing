# Table 1 — Security-Relevant Validation Rules & Mutation Operators (living doc)

The systematization that seeds the adversarial corpus. Each rule → a spec citation
→ one or more mutation operators producing MUST-REJECT test cases. "Impl?" tracks
whether the operator exists in the harness yet.

Legend: ✅ in the corpus · 🔬 verified by probe, corpus integration pending · 🔜 planned · fmt = SD (SD-JWT-VC) / MD (mdoc)

## SD-JWT-VC (JSON/JOSE)

| ID | Rule (verifier MUST…) | Spec ref | Mutation operator(s) | Impl? |
|----|----------------------|----------|----------------------|-------|
| SD-1 | Verify issuer JWS signature | RFC 9901 §7.1 | `tamper_issuer_signature` | ✅ |
| SD-2 | Reject `alg: none` / unsecured JWS | RFC 9901 §7.1, RFC 8725 | `alg_none` | ✅ |
| SD-3 | Reject alg confusion (RS↔HS), alg not in allow-list | RFC 8725 | `alg_confusion_rs_hs` | ✅ |
| SD-4 | `_sd_alg` is a registered, strong hash (not none/weak) | RFC 9901 §4.1.1 | `sd_alg_none`, `sd_alg_weak` (issuer-side) | ✅ |
| SD-5 | Recompute each disclosure digest; MUST match `_sd` | RFC 9901 §7 (Verification and Processing) | `forge_disclosure_value` | ✅ |
| SD-6 | Every presented disclosure MUST match some digest | RFC 9901 §7 (Verification and Processing) | `unmatched_disclosure` | ✅ |
| SD-7 | The same digest value MUST NOT appear more than once | RFC 9901 **§4.1** (normative prohibition), enforced at **§7.1 step 4** | `duplicate_disclosure` | ✅ |
| SD-8 | Decoy digests MUST NOT resolve to claims / leak | RFC 9901 §4.2.5 | *n/a — decoys are random; resolving one needs a SHA-256 preimage* | — |
| SD-9 | KB-JWT present when holder binding required | RFC 9901 §8 | `drop_kb_jwt` | ✅ |
| SD-10 | KB-JWT `nonce` MUST match verifier's | RFC 9901 §8 | `wrong_nonce` | ✅ |
| SD-11 | KB-JWT `aud` MUST match verifier | RFC 9901 §8 | `wrong_aud` | ✅ |
| SD-12 | KB-JWT `sd_hash` MUST cover presented SD-JWT | RFC 9901 §8 | `tamper_after_kb` | ✅ |
| SD-13 | KB-JWT signed by key in `cnf`; no key substitution | RFC 9901 §8 | `kb_wrong_key`, `cnf_swap` | ✅ |
| SD-14 | KB-JWT `typ: kb+jwt`; `iat` within window | RFC 9901 §8 | `kb_wrong_typ`, `kb_stale_iat` | ✅ |
| SD-15 | Canonical base64url (reject padding/whitespace) | RFC 7515 | *n/a — every disclosure byte is covered by its `_sd` digest and every payload byte by the signature, so re-encoding collapses into SD-5/SD-1* | — |
| SD-16 | JSON duplicate-key handling in disclosures | RFC 8259 | `disclosure_duplicate_json_key` (AMBIGUOUS: digest stays valid, resolution unspecified) | ✅ |
| SD-17 | `exp`/`nbf` validity enforced | RFC 9901 §7 | `expired`, `not_yet_valid` | ✅ |
| SD-18 | `vct`/header `typ` (`dc+sd-jwt`) not confusable | [SD-JWT-VC] `draft-ietf-oauth-sd-jwt-vc-19` §2.2.2.1 (**pin the draft number** — section numbering has moved across revisions) | `vct_mismatch` (capability gap in all three libraries — no expected-`vct` parameter exists) | ✅ |

## ISO mdoc (CBOR/COSE)

| ID | Rule (verifier MUST…) | Spec ref | Mutation operator(s) | Impl? |
|----|----------------------|----------|----------------------|-------|
| MD-1 | Verify MSO COSE_Sign1 signature; alg allow-list | ISO 18013-5 §9.1.2 | `mso_tamper_sig`, `mso_alg` | ✅ |
| MD-2 | Issuer `x5chain` validates to an IACA trust anchor | ISO 18013-5 §9.1.2 | `bad_x5chain`, `untrusted_iaca` | ✅ |
| MD-3 | `ValidityInfo` enforced (validFrom/Until, signed) | ISO 18013-5 §9.1.2 | `mso_expired`, `mso_notyet` | ✅ |
| MD-4 | Each `IssuerSignedItem` digest matches MSO `valueDigests` | ISO 18013-5 §9.1.2 | `forge_data_element` | ✅ |
| MD-5a | Repeated (byte-identical) `IssuerSignedItem` | **No normative basis found** — in three independent public reproductions of ISO §9.3's five-step procedure (the standard itself is paywalled and was not consulted), no step requires uniqueness, and a byte-identical repeat *satisfies* step 3. Relabelled REJECT → **AMBIGUOUS**; cf. RFC 9901 §4.1, which *does* mandate it for SD-JWT. **Dated 2026-09-16: `@owf/mdoc` 0.8.0 now rejects it** (via the `elementIdentifier` check, which a byte-identical repeat also trips), added voluntarily absent any ISO requirement | `duplicate_digest_id` (reported, not scored) | ✅ |
| MD-5c | Two digest-valid items sharing an `elementIdentifier` under distinct `digestID`s | No normative basis found; isolates the identifier invariant that MD-5a conflates with `digestID` repetition. **Result: all four implementations accept at the versions studied; resolution is last-wins, so the second value reaches the caller. Superseded in part 2026-09-16 — `@owf/mdoc` 0.8.0, published that day, rejects it on the issuer-signed path** | `duplicate_element_identifier` (issuer-side fixture) | ✅ |
| MD-5b | Reject two items sharing a `digestID` with *different* values | ISO 18013-5 §9.1.2.5 / §9.3 step 3 (each returned item's digest MUST equal the MSO digest) | `conflicting_digest_id` | ✅ |
| MD-6 | `DeviceAuth` (sig/MAC) verifies vs MSO device key | ISO 18013-5 §9.1.3 | `device_wrong_key` | ✅ |
| MD-7 | `SessionTranscript` binds response to THIS session | ISO 18013-5 §9.1.5 | `replay_cross_session` | ✅ |
| MD-8 | Reject added/tampered data elements not in MSO | ISO 18013-5 §8.3 | `inject_element` | ✅ |
| MD-9 | CBOR canonical / non-malleable (dup keys, indefinite-len) | RFC 8949 §4.2; cf. EverCBOR | *n/a — each `IssuerSignedItem` is covered by an MSO `valueDigest`, so any re-encoding collapses into MD-4* | — |
| MD-10 | COSE protected vs unprotected header consistency | RFC 9052 | `strip_x5chain` (the unprotected header is the one genuinely unsigned region) | ✅ |
| MD-11 | Integer/length bounds (no overflow/OOB) | RFC 8949 | *n/a — same digest coverage as MD-9; malformed lengths break the digest first* | — |
| MD-12 | Response-envelope fields consistent with the signed MSO | **ISO 18013-5 §9.3 validation procedure, step 4**: "Verify that the DocType in the MSO matches the relevant DocType in the Documents structure" (cited as *9.3.1 step 4* by `@owf/mdoc`) | `duplicate_document`, `doctype_mismatch` | ✅ |

## Oracle labelling notes
- Every REJECT label is anchored to a spec clause above; AMBIGUOUS cases (spec unclear)
  are tracked separately in `lab-notebook.md` and reported as spec-defect candidates.
- **KB-masking caveat (important):** when a KB-JWT is present, SD-5/SD-6 can be caught by
  the KB `sd_hash` (SD-12) instead of the `_sd` digest path. To test SD-5/SD-6 *in
  isolation* the corpus MUST include **KB-absent** variants (plain SD-JWT / verifier not
  expecting holder binding). See lab-notebook entry 2026-09-15.
