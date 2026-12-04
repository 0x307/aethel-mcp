//! Test hooks, compiled only with debug assertions (so `cargo test` has them
//! and a release or installed binary does not).
//!
//! * `AETHEL_MCP_TEST_SECRETS_FILE=<path>`: each secret the server creates is
//!   appended to the file as one hex line, so a test can scan outputs for it.
//! * `AETHEL_MCP_TEST_LEAK=1`: every tool result also carries the most recent
//!   secret, as the planted leak the no-secrets scanner must catch.

use serde_json::{Map, Value};

#[cfg(debug_assertions)]
mod imp {
    use super::*;
    use std::io::Write;
    use std::sync::Mutex;

    static LAST: Mutex<Option<String>> = Mutex::new(None);

    pub fn record_secret(secret: &[u8]) {
        let hexed = crate::context::hex(secret);
        if let Ok(path) = std::env::var("AETHEL_MCP_TEST_SECRETS_FILE") {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{hexed}");
            }
        }
        *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(hexed);
    }

    pub fn maybe_leak(obj: &mut Map<String, Value>) {
        if std::env::var("AETHEL_MCP_TEST_LEAK").is_ok() {
            if let Some(s) = LAST.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                obj.insert("planted_leak".into(), Value::String(s));
            }
        }
    }
}

#[cfg(not(debug_assertions))]
mod imp {
    use super::*;
    pub fn record_secret(_secret: &[u8]) {}
    pub fn maybe_leak(_obj: &mut Map<String, Value>) {}
}

pub use imp::{maybe_leak, record_secret};
