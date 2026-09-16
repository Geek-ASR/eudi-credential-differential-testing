// Probe: spruceid/isomdl **0.2.0 (released on crates.io)**.
//
// Third independent mdoc lineage for RQ4. Drives `issuer_authentication` against a decoded
// `IssuerSigned`, matching the issuer-signed lifecycle already used for pyMDOC-CBOR and
// @owf/mdoc — no methodology change.
//
// Why not isomdl's own reader path: `reader::parse` filters documents on
// `doc_type == "org.iso.18013.5.1.mDL"`, while our corpus uses
// `eu.europa.ec.eudiw.pid.1`, so every case would be refused with DocumentTypeError — a
// doctype filter, not a security judgement. Driving IssuerSigned directly avoids that
// artifact.
//
// Protocol (identical to the Node shims):
//   stdin : {issuer_signed_b64, trusted_roots_der_b64: [..], use_anchor}
//   stdout: {decision, reason}
use std::io::Read;

use isomdl::definitions::issuer_signed::IssuerSigned;
use isomdl::definitions::x509::x5chain::X5CHAIN_COSE_HEADER_LABEL;
use isomdl::definitions::x509::X5Chain;
use isomdl::presentation::authentication::mdoc::issuer_authentication;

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

    // Recover the DS certificate from the COSE *unprotected* header (label 33), exactly as
    // isomdl's own reader does. With `strip-x5chain` this is absent, so the library's real
    // missing-chain path is exercised rather than a probe crash.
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

    match issuer_authentication(x5chain, &issuer_signed) {
        Ok(()) => out_accept(
            "issuer_authentication passed (0.2.0: COSE_Sign1 over MSO only)".into(),
            &issuer_signed,
        ),
        Err(e) => out("reject", format!("{e}")),
    }
}
