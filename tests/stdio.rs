mod common;
use common::*;
use serde_json::json;

#[test]
fn initialize_list_and_slice1_tools() {
    let mut s = Session::start();
    let tools = s.list_tools();
    for t in ["identity_info", "create_identity"] {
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
