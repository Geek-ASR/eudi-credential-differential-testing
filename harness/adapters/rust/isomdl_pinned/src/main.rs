// Probe: spruceid/isomdl pinned at **fcb49d15** (main HEAD, 2026-07-14) — i.e. *after*
// "Fix digest verification" (#132) and "Fix MSO validity period verification" (#133).
//
// This is the revision where the duplicate-digestID question is well posed: digest binding
// exists, so "does it track consumed digestIDs?" is answerable. Pinned to an immutable
// commit, not a branch, so the result stays reproducible.
//
// Protocol (identical to the Node shims):
//   stdin : {issuer_signed_b64, trusted_roots_der_b64: [..], use_anchor}
//   stdout: {decision, reason}
use std::io::Read;

use isomdl::definitions::issuer_signed::IssuerSigned;
use isomdl::definitions::x509::x5chain::X5CHAIN_COSE_HEADER_LABEL;
use isomdl::definitions::x509::X5Chain;
use isomdl::presentation::authentication::mdoc::{check_mso_validity, issuer_authentication};

// base64 is pinned to 0.13 to match isomdl's own dependency; that version predates the
// `Engine` trait and exposes free functions (isomdl itself uses `base64::decode`).
use serde_json::{json, Value};

fn out(decision: &str, reason: String) -> ! {
    println!("{}", json!({"decision": decision, "reason": reason}));
    std::process::exit(0);
}

/// Content oracle: what a relying party actually reads back after verification returns Ok.
/// This is what separates CLAIM-FORGERY (an attacker-controlled value reaches the caller)
/// from mere lenient parsing, so it must be measured, not assumed.
fn payload(issuer_signed: &IssuerSigned) -> Value {
    let mut m = serde_json::Map::new();
    if let Some(ns) = &issuer_signed.namespaces {
        for (_namespace, items) in ns.iter() {
            for item in items.iter() {
                let it = item.as_ref();
                let v = match &it.element_value {
                    ciborium::Value::Text(s) => Value::String(s.clone()),
                    ciborium::Value::Bool(b) => Value::Bool(*b),
                    ciborium::Value::Integer(i) => {
                        Value::String(format!("{:?}", i))
                    }
                    other => Value::String(format!("{other:?}")),
                };
                m.insert(it.element_identifier.clone(), v);
            }
        }
    }
    Value::Object(m)
}

fn out_accept(reason: String, issuer_signed: &IssuerSigned) -> ! {
    println!(
        "{}",
        json!({"decision": "accept", "reason": reason, "payload": payload(issuer_signed)})
    );
    std::process::exit(0);
}

fn main() {
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() {
        out("error", "failed to read stdin".into());
    }
    let req: Value = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => out("error", format!("bad request json: {e}")),
    };

    let isg_bytes = match req["issuer_signed_b64"].as_str().map(base64::decode) {
        Some(Ok(b)) => b,
        _ => out("error", "missing/invalid issuer_signed_b64".into()),
    };

    let issuer_signed: IssuerSigned = match isomdl::cbor::from_slice(&isg_bytes) {
        Ok(v) => v,
        Err(e) => out("reject", format!("IssuerSigned decode failed: {e:?}")),
    };

    let header = issuer_signed.issuer_auth.unprotected.clone();
    let x5chain = header
        .rest
        .iter()
        .find(|(label, _)| label == &coset::Label::Int(X5CHAIN_COSE_HEADER_LABEL))
        .map(|(_, value)| value.to_owned())
        .map(X5Chain::from_cbor);

    let x5chain = match x5chain {
        None => out("reject", "no x5chain in issuerAuth unprotected header".into()),
        Some(Err(e)) => out("reject", format!("x5chain parse failed: {e}")),
        Some(Ok(c)) => c,
    };

    // issuer_authentication here returns the signature-verified MSO and internally runs
    // verify_value_digests(). MSO validity is a separate call by design: that function's
    // own doc comment states callers must feed the returned MSO to check_mso_validity.
    let mso = match issuer_authentication(x5chain, &issuer_signed) {
        Ok(m) => m,
        Err(e) => out("reject", format!("{e}")),
    };

    if let Err(e) = check_mso_validity(&mso.validity_info, time::OffsetDateTime::now_utc()) {
        out("reject", format!("{e}"));
    }

    out_accept(
        "issuer_authentication + value-digest binding + MSO validity all passed".into(),
        &issuer_signed,
    );
}
