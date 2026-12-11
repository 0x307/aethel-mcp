//! The context rule, through the tools. The server hands the context string's
//! bytes to the library unchanged, so these check two things: contexts that
//! aethel-core 0.7 conflated stay apart, and a developer's own code can verify
//! what the tools produce with the same string.

mod common;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::*;
use serde_json::json;

fn long_pair() -> (String, String) {
    // Share their first 32 bytes, differ afterwards.
    let a = "0123456789abcdef0123456789abcdef-tail-one".to_string();
    let b = "0123456789abcdef0123456789abcdef-tail-two".to_string();
    assert_eq!(a.as_bytes()[..32], b.as_bytes()[..32]);
    (a, b)
}

fn nul_pair() -> (String, String) {
    ("checkout".to_string(), "checkout\0".to_string())
}

/// Through the tools: a projection made at one context never verifies at the other.
fn tools_reject(a: &str, b: &str) {
    let mut s = Session::start();
    let id = s.data("create_identity", json!({}));
    let handle = id["handle"].as_str().unwrap().to_string();
    let pk = id["public_identity"]["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let pa = s.data("project_identity", json!({"handle": handle, "context": a}));
    let pb = s.data("project_identity", json!({"handle": handle, "context": b}));
    assert!(pa["tau"].is_string() && pb["tau"].is_string());
    assert_ne!(pa["tau"], pb["tau"], "context tags must differ");
    let projection = pa["projection"].as_str().unwrap();
    let sig = s.data(
        "sign_with_purpose",
        json!({"handle": handle, "purpose": "PLP_PRESENT_V1", "message_b64u": projection}),
    );
    let same = s.data(
        "verify_projection",
        json!({"projection": projection, "context": a, "signature": sig["signature"], "public_key": pk}),
    );
    assert_eq!(
        same["valid"], true,
        "control inside the tools: the right context verifies: {same}"
    );
    let other = s.data(
        "verify_projection",
        json!({"projection": projection, "context": b, "signature": sig["signature"], "public_key": pk}),
    );
    assert_eq!(
        other["valid"], false,
        "contexts {a:?} and {b:?} must verify as different: {other}"
    );
    assert!(other["reason"]
        .as_str()
        .unwrap()
        .contains("context mismatch"));
}

#[test]
fn contexts_sharing_32_bytes_are_different_through_the_tools() {
    let (a, b) = long_pair();
    tools_reject(&a, &b);
}

#[test]
fn trailing_nul_is_a_different_context_through_the_tools() {
    let (a, b) = nul_pair();
    tools_reject(&a, &b);
}

/// Interop: the library, given the plain string, accepts the tool's proof. A
/// server that transformed the context first would fail the positive case.
#[test]
fn the_sdk_verifies_a_tool_proof_with_the_plain_context() {
    let mut s = Session::start();
    let id = s.data("create_identity", json!({}));
    let handle = id["handle"].as_str().unwrap().to_string();
    let long = "x".repeat(10_000);
    let (a, b) = long_pair();
    for context in ["shop.example/checkout", "", long.as_str(), a.as_str()] {
        let p = s.data(
            "project_identity",
            json!({"handle": handle, "context": context}),
        );
        let decode = |k: &str| URL_SAFE_NO_PAD.decode(p[k].as_str().expect(k)).unwrap();
        let (projection, proof) = (decode("projection"), decode("proof"));
        let verify =
            |c: &[u8]| aethel_sdk::verify_projection_proof(&projection, &proof, c).unwrap();
        assert!(verify(context.as_bytes()), "{context:?}");
        let other = if context == a {
            b.clone()
        } else {
            format!("{context}\0")
        };
        assert!(
            !verify(other.as_bytes()),
            "{context:?} accepted as {other:?}"
        );
    }
}
