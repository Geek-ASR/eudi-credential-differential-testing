# Reproducibility entry points. Everything is free/open-source and runs locally.
#
#   make setup      one-time: Python venv + Node deps for the subprocess adapters
#   make reproduce  regenerate every result in results/ from scratch
#   make poc        run the coordinated-disclosure proofs-of-concept
#   make clean      drop generated results

VENV := ./.venv
PY   := $(VENV)/bin/python
PIP  := $(VENV)/bin/pip
NODE_DIR := harness/adapters/node
RUST_DIR := harness/adapters/rust

.PHONY: setup reproduce poc verify-stability clean

setup:
	python3 -m venv $(VENV)
	$(PIP) install --quiet --upgrade pip
	$(PIP) install --quiet -r requirements.txt
	cd $(NODE_DIR) && npm install --no-fund --no-audit
	# Rust adapter (spruceid/isomdl, the third mdoc lineage). Both revisions are built:
	# the released crate (scored) and an immutable pinned commit (pre-release comparison).
	# Cargo.lock is committed, so dependency resolution is reproducible.
	cd $(RUST_DIR)/isomdl_released && cargo build --locked
	cd $(RUST_DIR)/isomdl_pinned   && cargo build --locked

reproduce:
	$(PY) run_demo.py

poc:
	@echo "== D-1: pyMDOC-CBOR accepts an untrusted, self-signed issuer =="
	-$(PY) disclosure/poc_pymdoccbor_untrusted_issuer.py
	@echo
	@echo "== D-3: sd-jwt-python silently drops unreferenced disclosures =="
	-$(PY) disclosure/poc_sdjwt_python_unmatched_disclosure.py

verify-stability:
	@echo "Running the suite twice and comparing decisions..."
	$(PY) tools/check_stability.py

clean:
	rm -f results/*.json
