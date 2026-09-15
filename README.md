# Differential & Adversarial Security Testing of EUDI Credential-Format Libraries

Research project: the first systematic **differential/adversarial** security evaluation of
open-source libraries implementing the two EU Digital Identity Wallet (eIDAS 2.0) credential
formats — **SD-JWT-VC** (JSON/JOSE) and **ISO/IEC 18013-5 mdoc** (CBOR/COSE).

We generate a corpus of valid and adversarial credential presentations, run each through
multiple independent library verifiers, and measure (a) cross-implementation agreement,
(b) per-library **validation-strictness**, (c) **silent-accept** security findings, and
(d) a novel **JOSE-vs-COSE** robustness comparison.

- Full design & 3-month plan: [`research-design.md`](research-design.md)
- Rule systematization (Table 1): [`paper/validation-rules.md`](paper/validation-rules.md)
- Running record of findings: [`lab-notebook.md`](lab-notebook.md)
- Topic selection & literature: [`research-topics-v2.md`](research-topics-v2.md)

## Constraints
₹0 research: free/OSS, public data, local compute only. No paid APIs/LLM tokens/cloud/
commercial tools/paid datasets. (AI, if any, runs locally and is never load-bearing.)

## Setup (₹0, local)
```bash
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
```

## Run the SD-JWT-VC differential demo
```bash
./.venv/bin/python run_demo.py
```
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
Working end-to-end SD-JWT-VC differential harness with one real adapter (`sd-jwt-python`)
and 9 mutation operators. Next: KB-absent variants, a second implementation (Node/TS),
more operators, then the mdoc track. See `lab-notebook.md`.

## Ethics
All targets are open-source and tested locally. Confirmed vulnerabilities go through
coordinated disclosure before public release.
