mod common;
use common::*;
use serde_json::json;

#[test]
fn every_tool_result_carries_the_label_and_never_the_banned_words() {
    let mut s = Session::start();
    let listed = s.list_tools();
    for t in ALL_TOOLS {
        assert!(listed.iter().any(|x| x == t), "tools/list missing {t}");
    }
    assert_eq!(
        listed.len(),
        ALL_TOOLS.len(),
        "unexpected extra tools: {listed:?}"
    );
    full_session(&mut s);
    assert!(s.outputs.len() >= 12);
    for o in &s.outputs {
        assert!(has_label(o), "result without the exact label: {o}");
        // Banned words never appear, except the label's own "not a third-party audit".
        let text = o.to_string().replace(LABEL, "").to_lowercase();
        for banned in [
            "production-ready",
            "production ready",
            "certified",
            "fips validated",
            "audited",
        ] {
            assert!(!text.contains(banned), "banned word {banned:?} in {o}");
        }
    }
    // Every tool was exercised.
    for t in ALL_TOOLS {
        assert!(
            s.outputs
                .iter()
                .any(|o| o["structuredContent"]["tool"] == t),
            "{t} produced no output"
        );
    }
}

/// Positive control: the check fails when the label is missing or altered.
#[test]
fn a_result_without_the_label_fails() {
    let mut s = Session::start();
    let r = s.call("identity_info", json!({}));
    assert!(has_label(&r));

    let mut no_structured = r.clone();
    no_structured["structuredContent"]
        .as_object_mut()
        .unwrap()
        .remove("label");
    assert!(!has_label(&no_structured));

    let mut no_text = r.clone();
    no_text["content"] = json!([{"type": "text", "text": "{}"}]);
    assert!(!has_label(&no_text));

    let mut altered = r.clone();
    altered["structuredContent"]["label"] = json!("development use; AI-reviewed, fuzzed, scanned");
    assert!(!has_label(&altered));
}
