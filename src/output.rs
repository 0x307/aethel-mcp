//! Result building. Every result, success or refusal, goes through here so the
//! label can never be forgotten.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rmcp::model::CallToolResult;
use serde_json::{json, Map, Value};

use crate::brand::LABEL;

/// Base64url without padding.
pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode base64url (padding tolerated).
pub fn unb64u(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s.trim().trim_end_matches('='))
        .map_err(|_| "value is not valid base64url".to_string())
}

fn base(
    tool: &str,
    algorithm: Value,
    limitations: &[&str],
    is_refusal: bool,
) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("label".into(), json!(LABEL));
    m.insert("tool".into(), json!(tool));
    m.insert("algorithm".into(), algorithm);
    if !limitations.is_empty() {
        m.insert("limitations".into(), json!(limitations));
    }
    m.insert("refused".into(), json!(is_refusal));
    m
}

/// A successful result. `data` must be a JSON object; its fields are merged in.
pub fn done(tool: &str, algorithm: Value, limitations: &[&str], data: Value) -> CallToolResult {
    let mut m = base(tool, algorithm, limitations, false);
    if let Value::Object(d) = data {
        m.extend(d);
    }
    crate::hooks::maybe_leak(&mut m);
    CallToolResult::structured(Value::Object(m))
}

/// A refusal or failure. Still labelled.
pub fn refuse(tool: &str, algorithm: Value, limitations: &[&str], reason: &str) -> CallToolResult {
    let mut m = base(tool, algorithm, limitations, true);
    m.insert("reason".into(), json!(reason));
    crate::hooks::maybe_leak(&mut m);
    CallToolResult::structured_error(Value::Object(m))
}
