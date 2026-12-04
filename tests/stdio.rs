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
        .contains("hashed to 32 bytes"));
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
