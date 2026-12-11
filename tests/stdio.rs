mod common;
use common::*;
use serde_json::json;

#[test]
fn initialize_list_and_slice1_tools() {
    let mut s = Session::start();
    let tools = s.list_tools();
    for t in [
        "identity_info",
        "create_identity",
        "project_identity",
        "sign_with_purpose",
        "verify_projection",
    ] {
        assert!(tools.iter().any(|x| x == t), "missing tool {t}: {tools:?}");
    }
    let info = s.data("identity_info", json!({}));
    assert_eq!(info["component"]["match"], true);
    assert_eq!(
        info["component"]["declared_sha256"],
        info["component"]["computed_sha256"]
    );
    assert!(info["key_persistence"]
        .as_str()
        .unwrap()
        .contains("memory only"));
    let id = s.data("create_identity", json!({}));
    assert!(id["handle"].as_str().unwrap().starts_with("key-"));
    assert!(id["public_identity"]["public_key"]
        .as_str()
        .unwrap()
        .starts_with('z'));
    assert_eq!(id["label"], LABEL);
}

fn assert_labelled(v: &serde_json::Value) {
    assert_eq!(v["label"], LABEL, "result missing label: {v}");
}

/// create -> project -> sign -> verify valid; different context invalid; tampering invalid.
#[test]
fn projection_round_trip() {
    let mut s = Session::start();
    let id = s.data("create_identity", json!({}));
    let handle = id["handle"].as_str().unwrap().to_string();
    let pk = id["public_identity"]["public_key"]
        .as_str()
        .unwrap()
        .to_string();

    let proj = s.data(
        "project_identity",
        json!({"handle": handle, "context": "checkout-session"}),
    );
    assert_labelled(&proj);
    assert!(proj["limitations"]
        .to_string()
        .contains("not yet timing-tested"));
    let projection = proj["projection"].as_str().unwrap().to_string();

    let sig = s.data(
        "sign_with_purpose",
        json!({"handle": handle, "purpose": "PLP_PRESENT_V1", "message_b64u": projection}),
    );
    assert_labelled(&sig);
    assert!(sig["limitations"]
        .to_string()
        .contains("not yet timing-tested"));
    let signature = sig["signature"].as_str().unwrap().to_string();

    let ok = s.data(
        "verify_projection",
        json!({"projection": projection, "context": "checkout-session", "signature": signature, "public_key": pk}),
    );
    assert_labelled(&ok);
    assert_eq!(ok["valid"], true, "{ok}");

    // Same handle lookup path works too.
    let ok2 = s.data(
        "verify_projection",
        json!({"projection": projection, "context": "checkout-session", "signature": signature, "handle": handle}),
    );
    assert_eq!(ok2["valid"], true);

    // Different context: invalid, and the reason says why.
    let bad = s.data(
        "verify_projection",
        json!({"projection": projection, "context": "another-session", "signature": signature, "public_key": pk}),
    );
    assert_eq!(bad["valid"], false);
    assert!(bad["reason"].as_str().unwrap().contains("context mismatch"));

    // A different key's signature is invalid.
    let other = s.data("create_identity", json!({}));
    let other_pk = other["public_identity"]["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let wrong_key = s.data(
        "verify_projection",
        json!({"projection": projection, "context": "checkout-session", "signature": signature, "public_key": other_pk}),
    );
    assert_eq!(wrong_key["valid"], false);
    assert_eq!(wrong_key["checks"]["signature_valid"], false);

    // A signature under another purpose does not verify as a presentation.
    let other_purpose = s.data(
        "sign_with_purpose",
        json!({"handle": handle, "purpose": "CREDENTIAL_V1", "message_b64u": projection}),
    );
    let wrong_purpose = s.data(
        "verify_projection",
        json!({"projection": projection, "context": "checkout-session", "signature": other_purpose["signature"], "public_key": pk}),
    );
    assert_eq!(wrong_purpose["valid"], false);
}

#[test]
fn unknown_purpose_refused_and_unknown_handle_refused() {
    let mut s = Session::start();
    let id = s.data("create_identity", json!({}));
    let handle = id["handle"].as_str().unwrap();
    let r = s.call(
        "sign_with_purpose",
        json!({"handle": handle, "purpose": "made-up/purpose/v1", "message": "hi"}),
    );
    assert_eq!(r["isError"], true);
    let d = &r["structuredContent"];
    assert_labelled(d);
    assert_eq!(d["refused"], true);
    assert!(d["reason"].as_str().unwrap().contains("unknown purpose"));
    assert!(d.get("signature").is_none());

    let r = s.call(
        "sign_with_purpose",
        json!({"handle": "key-000000000000", "purpose": "PLP_PRESENT_V1", "message": "hi"}),
    );
    assert_eq!(r["isError"], true);
    assert_labelled(&r["structuredContent"]);
}

#[test]
fn sealed_box_round_trip_and_wrong_handle() {
    let mut s = Session::start();
    let a = s.data("create_identity", json!({}));
    let b = s.data("create_identity", json!({}));
    let (ha, hb) = (a["handle"].as_str().unwrap(), b["handle"].as_str().unwrap());

    let enc = s.data(
        "sealed_box_encrypt",
        json!({"recipient_handle": ha, "message": "attack at dawn", "aad": "ctx1"}),
    );
    assert_labelled(&enc);
    assert!(enc["algorithm"]["kem"].as_str().unwrap().contains("X-Wing"));
    let boxed = enc["sealed_box"].clone();
    assert_eq!(boxed["kem_algorithm"], "x_wing", "{boxed}");
    let dec = s.data(
        "sealed_box_decrypt",
        json!({"handle": ha, "sealed_box": boxed, "aad": "ctx1"}),
    );
    assert_labelled(&dec);
    assert_eq!(dec["plaintext"], "attack at dawn");
    let obj = dec.as_object().unwrap();
    for k in obj.keys() {
        assert!(
            !k.contains("secret") && !k.contains("key"),
            "unexpected field {k}"
        );
    }

    // Wrong handle fails.
    let r = s.call(
        "sealed_box_decrypt",
        json!({"handle": hb, "sealed_box": boxed, "aad": "ctx1"}),
    );
    assert_eq!(r["isError"], true);
    assert!(r["structuredContent"].get("plaintext").is_none());
    assert_labelled(&r["structuredContent"]);

    // Wrong aad fails.
    let r = s.call(
        "sealed_box_decrypt",
        json!({"handle": ha, "sealed_box": boxed, "aad": "other"}),
    );
    assert_eq!(r["isError"], true);

    // Sealing to a supplied public key works the same way.
    let pk = b["public_identity"]["kem_public_key"].as_str().unwrap();
    let enc2 = s.data(
        "sealed_box_encrypt",
        json!({"recipient_kem_public_key": pk, "message_b64u": "__4"}),
    );
    let dec2 = s.data(
        "sealed_box_decrypt",
        json!({"handle": hb, "sealed_box": enc2["sealed_box"]}),
    );
    assert_eq!(dec2["plaintext_encoding"], "base64url");
    assert_eq!(dec2["plaintext"], "__4");
}

#[test]
fn delegation_round_trip_and_bounds() {
    let mut s = Session::start();
    let owner = s.data("create_identity", json!({}));
    let agent = s.data("create_identity", json!({}));
    let stranger = s.data("create_identity", json!({}));
    let (oh, ah, sh) = (
        owner["handle"].as_str().unwrap(),
        agent["handle"].as_str().unwrap(),
        stranger["handle"].as_str().unwrap(),
    );
    let d = s.data(
        "delegate",
        json!({"owner_handle": oh, "agent_handle": ah, "audience": "https://seller.example",
               "actions": ["transfer"], "max_per_invocation": 100}),
    );
    assert_labelled(&d);
    let del = d["delegation"].as_str().unwrap().to_string();

    let check = |s: &mut Session, over: serde_json::Value| {
        let mut args = json!({"delegation": del, "audience": "https://seller.example", "action": "transfer",
            "amount": 50, "owner_handle": oh, "agent_handle": ah});
        for (k, v) in over.as_object().unwrap() {
            args[k] = v.clone();
        }
        s.data("verify_delegation", args)
    };

    let ok = check(&mut s, json!({}));
    assert_labelled(&ok);
    assert_eq!(ok["authorised"], true, "{ok}");
    assert_eq!(ok["obligations"]["human_approval_required"], false);

    // Beyond the bound.
    let over = check(&mut s, json!({"amount": 101}));
    assert_eq!(over["authorised"], false);
    assert!(over["reason"]
        .as_str()
        .unwrap()
        .contains("outside what was delegated"));
    // At the bound still fine.
    assert_eq!(check(&mut s, json!({"amount": 100}))["authorised"], true);
    // Wrong action, wrong agent, wrong audience, unrecognised owner.
    assert_eq!(
        check(&mut s, json!({"action": "withdraw"}))["authorised"],
        false
    );
    assert_eq!(
        check(&mut s, json!({"agent_handle": sh}))["authorised"],
        false
    );
    assert_eq!(
        check(&mut s, json!({"audience": "https://other.example"}))["authorised"],
        false
    );
    assert_eq!(
        check(&mut s, json!({"owner_handle": sh}))["authorised"],
        false
    );
    // Expired: check far in the future.
    let late = check(&mut s, json!({"now_unix": 4_000_000_000u64}));
    assert_eq!(late["authorised"], false);
    // No amount while an amount ceiling is set: refused.
    let mut args = json!({"delegation": del, "audience": "https://seller.example", "action": "transfer",
        "owner_handle": oh, "agent_handle": ah});
    assert_eq!(
        s.data("verify_delegation", args.clone())["authorised"],
        false
    );
    args["amount"] = json!(1);
    assert_eq!(s.data("verify_delegation", args)["authorised"], true);

    // A tampered delegation is refused.
    let mut raw = base64_decode(&del);
    let mid = raw.len() / 2;
    raw[mid] ^= 0x01;
    let tampered = base64_encode(&raw);
    let t = check(&mut s, json!({"delegation": tampered}));
    assert_eq!(t["authorised"], false, "tampered delegation accepted: {t}");
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}
fn base64_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A delegation the tool issues is a real aethel-auth delegation: the library
/// accepts it from public data, and the same call that requires hybrid
/// signatures refuses it.
#[test]
fn a_tool_delegation_verifies_with_aethel_auth_directly() {
    use base64::Engine;
    let mut s = Session::start();
    let owner = s.data("create_identity", json!({}));
    let agent = s.data("create_identity", json!({}));
    let d = s.data(
        "delegate",
        json!({"owner_handle": owner["handle"], "agent_handle": agent["handle"],
               "audience": "https://seller.example", "actions": ["transfer"]}),
    );
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(d["delegation"].as_str().unwrap())
        .unwrap();
    let delegation = aethel_auth::Delegation::from_bytes(&bytes).unwrap();
    let none: Vec<Vec<u8>> = Vec::new();
    let no_ids: Vec<[u8; 32]> = Vec::new();
    let check = |require_hybrid: bool| {
        aethel_auth::authorise(
            &delegation,
            b"https://seller.example",
            std::slice::from_ref(&delegation.principal_key),
            &none,
            &no_ids,
            &delegation.delegate_key,
            b"transfer",
            None,
            delegation.not_before,
            require_hybrid,
        )
        .map(|_| ())
    };
    assert_eq!(check(false), Ok(()));
    assert_eq!(
        check(true),
        Err(aethel_auth::AuthError::AlgorithmNotAccepted)
    );
}
