//! The context rule, through the tools, with a positive control that shows the
//! unhashed path really does conflate the contexts.

mod common;
use aethel_core::signing::Identity as CoreIdentity;
use aethel_core::wire;
use common::*;
use rand_core::{OsRng, RngCore};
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
    assert_ne!(
        pa["context_hash"], pb["context_hash"],
        "hashed contexts must differ"
    );
    assert_ne!(pa["tau"], pb["tau"]);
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

/// Positive control: the same pairs passed unhashed straight to aethel-core
/// verify as the same context. If aethel-core ever stops conflating them this
/// fails, which is the signal that the wrapper hash can be revisited.
fn core_conflates(a: &str, b: &str) -> bool {
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let id = CoreIdentity::generate(&entropy).unwrap();
    let mut rho = [0u8; 32];
    OsRng.fill_bytes(&mut rho);
    let projection = id.project_at_context(a.as_bytes(), &rho).unwrap();
    let proof = id.prove(a.as_bytes(), &rho).unwrap();
    let pb = wire::encode_projection(&projection);
    let proofb = wire::encode_proof(&proof);
    assert!(
        wire::verify_projection(&pb, &proofb, a.as_bytes()).unwrap(),
        "control sanity: own context verifies"
    );
    wire::verify_projection(&pb, &proofb, b.as_bytes()).unwrap()
}

#[test]
fn positive_control_unhashed_core_conflates_the_pairs() {
    let (a, b) = long_pair();
    assert!(
        core_conflates(&a, &b),
        "aethel-core no longer conflates contexts sharing 32 bytes"
    );
    let (a, b) = nul_pair();
    assert!(
        core_conflates(&a, &b),
        "aethel-core no longer conflates a context and its NUL-padded form"
    );
}

/// The same conflation is visible one level up, in the SDK the tools use.
#[test]
fn positive_control_unhashed_sdk_gives_the_same_tag() {
    let mut id = aethel_sdk::Identity::generate().unwrap();
    let (a, b) = long_pair();
    assert_eq!(
        id.project_at(a.as_bytes()).unwrap().tau(),
        id.project_at(b.as_bytes()).unwrap().tau()
    );
    let (a, b) = nul_pair();
    assert_eq!(
        id.project_at(a.as_bytes()).unwrap().tau(),
        id.project_at(b.as_bytes()).unwrap().tau()
    );
}
