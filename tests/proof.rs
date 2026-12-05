//! The PLP zero-knowledge proof through the tools (0.2.0, aethel-sdk 0.9.3).
//!
//! Every negative case here is paired with a positive one in the same session,
//! so a verifier that always says no cannot pass, and one that always says yes
//! fails the negatives.

mod common;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::*;
use serde_json::{json, Value};

struct Proven {
    handle: String,
    public_key: String,
    projection: String,
    proof: String,
}

fn proven(s: &mut Session, context: &str) -> Proven {
    let id = s.data("create_identity", json!({}));
    let handle = id["handle"].as_str().unwrap().to_string();
    let public_key = id["public_identity"]["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let p = s.data(
        "project_identity",
        json!({"handle": handle, "context": context}),
    );
    Proven {
        handle,
        public_key,
        projection: p["projection"].as_str().unwrap().to_string(),
        proof: p["proof"]
            .as_str()
            .expect("project_identity returns a proof")
            .to_string(),
    }
}

fn verify(s: &mut Session, args: Value) -> Value {
    s.data("verify_projection", args)
}

#[test]
fn proof_verifies_at_its_context_and_not_elsewhere() {
    let mut s = Session::start();
    let a = proven(&mut s, "shop.example/checkout");

    let ok = verify(
        &mut s,
        json!({"projection": a.projection, "proof": a.proof, "context": "shop.example/checkout"}),
    );
    assert_eq!(ok["valid"], true, "{ok}");
    assert_eq!(ok["checks"]["plp_proof_checked"], true);
    assert_eq!(ok["checks"]["plp_proof_valid"], true);
    assert_eq!(ok["checks"]["signature_checked"], false);
    assert!(has_label(&s.call(
        "verify_projection",
        json!({"projection": a.projection, "proof": a.proof, "context": "shop.example/checkout"})
    )));

    let other = verify(
        &mut s,
        json!({"projection": a.projection, "proof": a.proof, "context": "other.example"}),
    );
    assert_eq!(other["valid"], false, "{other}");
    assert!(other["reason"]
        .as_str()
        .unwrap()
        .contains("context mismatch"));
}

#[test]
fn proof_from_another_projection_fails() {
    let mut s = Session::start();
    let a = proven(&mut s, "shop.example/checkout");
    let b = proven(&mut s, "shop.example/checkout");
    // Same identity, fresh projection: its proof is about a different salt.
    let a2 = s.data(
        "project_identity",
        json!({"handle": a.handle, "context": "shop.example/checkout"}),
    );

    for (label, proof) in [
        ("another identity's proof", b.proof.clone()),
        (
            "the same identity's proof for a fresh projection",
            a2["proof"].as_str().unwrap().to_string(),
        ),
    ] {
        let r = verify(
            &mut s,
            json!({"projection": a.projection, "proof": proof, "context": "shop.example/checkout"}),
        );
        assert_eq!(r["valid"], false, "{label}: {r}");
        assert_eq!(r["checks"]["plp_proof_valid"], false, "{label}: {r}");
    }
    // Control in the same session: each pair verifies with its own proof.
    let rb = verify(
        &mut s,
        json!({"projection": b.projection, "proof": b.proof, "context": "shop.example/checkout"}),
    );
    assert_eq!(rb["valid"], true, "{rb}");
}

#[test]
fn tampered_proof_fails() {
    let mut s = Session::start();
    let a = proven(&mut s, "login:demo-app");
    let mut bytes = URL_SAFE_NO_PAD.decode(&a.proof).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let tampered = URL_SAFE_NO_PAD.encode(&bytes);
    let r = verify(
        &mut s,
        json!({"projection": a.projection, "proof": tampered, "context": "login:demo-app"}),
    );
    assert_eq!(r["valid"], false, "{r}");
    assert_eq!(r["checks"]["plp_proof_valid"], false);
    let ok = verify(
        &mut s,
        json!({"projection": a.projection, "proof": a.proof, "context": "login:demo-app"}),
    );
    assert_eq!(ok["valid"], true, "{ok}");
}

#[test]
fn proof_and_signature_together() {
    let mut s = Session::start();
    let a = proven(&mut s, "login:demo-app");
    let b = proven(&mut s, "login:demo-app");
    let sig = s.data(
        "sign_with_purpose",
        json!({"handle": a.handle, "purpose": "PLP_PRESENT_V1", "message_b64u": a.projection}),
    );
    let both = verify(
        &mut s,
        json!({"projection": a.projection, "proof": a.proof, "signature": sig["signature"],
               "public_key": a.public_key, "context": "login:demo-app"}),
    );
    assert_eq!(both["valid"], true, "{both}");
    assert_eq!(both["checks"]["plp_proof_valid"], true);
    assert_eq!(both["checks"]["signature_valid"], true);

    // A valid proof does not rescue a signature checked against the wrong key.
    let wrong_key = verify(
        &mut s,
        json!({"projection": a.projection, "proof": a.proof, "signature": sig["signature"],
               "public_key": b.public_key, "context": "login:demo-app"}),
    );
    assert_eq!(wrong_key["valid"], false, "{wrong_key}");
    assert_eq!(wrong_key["checks"]["plp_proof_valid"], true);
    assert_eq!(wrong_key["checks"]["signature_valid"], false);
}

#[test]
fn neither_proof_nor_signature_is_refused() {
    let mut s = Session::start();
    let a = proven(&mut s, "login:demo-app");
    let r = s.call(
        "verify_projection",
        json!({"projection": a.projection, "context": "login:demo-app"}),
    );
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(r["structuredContent"]["refused"], true);
    assert!(has_label(&r));
}

#[test]
fn refs_carry_values_between_tools() {
    let mut s = Session::start();
    let id = s.data("create_identity", json!({}));
    let handle = id["handle"].as_str().unwrap().to_string();
    let p = s.data(
        "project_identity",
        json!({"handle": handle, "context": "login:demo-app"}),
    );
    let pref = p["projection_ref"].as_str().unwrap().to_string();
    let fref = p["proof_ref"].as_str().unwrap().to_string();
    assert!(pref.starts_with("projection-") && fref.starts_with("proof-"));

    let sig = s.data(
        "sign_with_purpose",
        json!({"handle": handle, "purpose": "PLP_PRESENT_V1", "message_ref": pref}),
    );
    let sref = sig["signature_ref"].as_str().unwrap().to_string();
    // The ref signs the same bytes as the full value: the base64 signature verifies too.
    let by_value = verify(
        &mut s,
        json!({"projection": p["projection"], "signature": sig["signature"],
               "handle": handle, "context": "login:demo-app"}),
    );
    assert_eq!(by_value["valid"], true, "{by_value}");

    let both = verify(
        &mut s,
        json!({"projection_ref": pref, "proof_ref": fref, "signature_ref": sref,
               "handle": handle, "context": "login:demo-app"}),
    );
    assert_eq!(both["valid"], true, "{both}");
    assert_eq!(both["checks"]["plp_proof_valid"], true);
    assert_eq!(both["checks"]["signature_valid"], true);

    let elsewhere = verify(
        &mut s,
        json!({"projection_ref": pref, "proof_ref": fref, "context": "other.example"}),
    );
    assert_eq!(elsewhere["valid"], false, "{elsewhere}");

    let unknown = s.call(
        "verify_projection",
        json!({"projection_ref": "projection-000000000000", "proof_ref": fref, "context": "login:demo-app"}),
    );
    assert_eq!(unknown["isError"], true, "{unknown}");

    let doubled = s.call(
        "verify_projection",
        json!({"projection": p["projection"], "projection_ref": pref, "proof_ref": fref, "context": "login:demo-app"}),
    );
    assert_eq!(doubled["isError"], true, "{doubled}");
}
