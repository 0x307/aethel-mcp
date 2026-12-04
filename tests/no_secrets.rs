//! No tool output may contain a secret the server holds. The server's X-Wing
//! seed is dumped by a debug-only hook so the scanner knows what to look for.
//! The ML-DSA key and PLP seed live inside the wasm component and cannot be
//! read out, so they are covered by the structure of the tools (no output field
//! exists for them) and by the key-name check, not by byte scanning.

mod common;
use common::*;
use serde_json::{json, Value};

fn hooks_expected() -> bool {
    std::env::var_os("AETHEL_MCP_BIN").is_none()
}

#[test]
fn full_session_outputs_contain_no_secret() {
    let mut s = Session::start();
    full_session(&mut s);
    let secrets = s.secrets();
    if secrets.is_empty() {
        assert!(
            !hooks_expected(),
            "debug hook produced no secrets for the scanner"
        );
        eprintln!("SKIP: binary has no test hooks (release build); run against a debug build for the byte scan");
        return;
    }
    assert!(secrets.len() >= 2);
    for sec in &secrets {
        assert_eq!(sec.len(), 32);
    }
    let findings = scan_for_secrets(&s.outputs, &secrets);
    assert!(findings.is_empty(), "secret leaked: {findings:?}");
    let mut names = Vec::new();
    for o in &s.outputs {
        secret_key_names(&o["structuredContent"], &mut names);
    }
    assert!(
        names.is_empty(),
        "output fields that name secrets: {names:?}"
    );
}

/// Positive control 1: the scanner finds a secret in every encoding it claims to handle.
#[test]
fn scanner_catches_every_encoding() {
    let secret: Vec<u8> = (1u8..=32)
        .map(|b| b.wrapping_mul(7).wrapping_add(3))
        .collect();
    for (how, needle) in encodings(&secret) {
        let out = vec![json!({"structuredContent": {"x": format!("before {needle} after")}})];
        let found = scan_for_secrets(&out, std::slice::from_ref(&secret));
        assert!(!found.is_empty(), "scanner missed {how}");
    }
    // And a clean output passes.
    let clean = vec![json!({"structuredContent": {"x": "nothing here"}})];
    assert!(scan_for_secrets(&clean, &[secret]).is_empty());
}

/// Positive control 2: a deliberate leak from the real server (debug hook) is caught.
#[test]
fn planted_leak_from_the_server_is_caught() {
    let mut s = Session::start_with(&[("AETHEL_MCP_TEST_LEAK", "1")]);
    s.data("create_identity", json!({}));
    s.data("identity_info", json!({}));
    let secrets = s.secrets();
    if secrets.is_empty() {
        assert!(!hooks_expected(), "debug hook produced no secrets");
        eprintln!("SKIP: binary has no test hooks");
        return;
    }
    let findings = scan_for_secrets(&s.outputs, &secrets);
    assert!(
        !findings.is_empty(),
        "the planted leak was not detected: scanner is blind"
    );
    // The leak sits in the field the hook adds, in hex.
    let leaked: Vec<&Value> = s
        .outputs
        .iter()
        .filter(|o| o["structuredContent"].get("planted_leak").is_some())
        .collect();
    assert!(!leaked.is_empty());
}
