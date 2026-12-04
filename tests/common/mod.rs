#![allow(dead_code)]
//! Minimal MCP stdio client for the integration tests.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

pub const LABEL: &str = "development use; AI-reviewed, fuzzed, scanned; not a third-party audit";

pub fn binary() -> PathBuf {
    match std::env::var_os("AETHEL_MCP_BIN") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_BIN_EXE_aethel-mcp")),
    }
}

pub struct Session {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    pub outputs: Vec<Value>,
    pub secrets_file: PathBuf,
}

impl Session {
    pub fn start() -> Self {
        Self::start_with(&[])
    }

    pub fn start_with(env: &[(&str, &str)]) -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let secrets_file =
            std::env::temp_dir().join(format!("aethel-mcp-secrets-{}-{n}.txt", std::process::id()));
        let _ = std::fs::remove_file(&secrets_file);
        let mut cmd = Command::new(binary());
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd.env("AETHEL_MCP_TEST_SECRETS_FILE", &secrets_file);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn server");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut s = Session {
            child,
            stdin,
            stdout,
            next_id: 1,
            outputs: vec![],
            secrets_file,
        };
        let init = s.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}),
        );
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        s.notify("notifications/initialized");
        s
    }

    fn send(&mut self, v: &Value) {
        writeln!(self.stdin, "{v}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn notify(&mut self, method: &str) {
        self.send(&json!({"jsonrpc": "2.0", "method": method}));
    }

    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).expect("read");
            assert!(n > 0, "server closed stdout");
            let v: Value = serde_json::from_str(line.trim()).expect("json line");
            if v.get("id") == Some(&json!(id)) {
                return v;
            }
        }
    }

    pub fn list_tools(&mut self) -> Vec<String> {
        let r = self.request("tools/list", json!({}));
        r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }

    /// Call a tool; returns the structured result object. Panics on a protocol error.
    pub fn call(&mut self, name: &str, args: Value) -> Value {
        let r = self.request("tools/call", json!({"name": name, "arguments": args}));
        let result = r
            .get("result")
            .unwrap_or_else(|| panic!("protocol error calling {name}: {r}"))
            .clone();
        self.outputs.push(result.clone());
        result
    }

    /// Structured content of a tool result.
    pub fn data(&mut self, name: &str, args: Value) -> Value {
        let r = self.call(name, args);
        r["structuredContent"].clone()
    }

    pub fn secrets(&self) -> Vec<Vec<u8>> {
        let text = std::fs::read_to_string(&self.secrets_file).unwrap_or_default();
        text.lines().filter(|l| !l.is_empty()).map(unhex).collect()
    }
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.secrets_file);
    }
}

/// Drive every tool at least once, including refusals. All outputs are kept in `s.outputs`.
pub fn full_session(s: &mut Session) {
    s.data("identity_info", json!({}));
    let a = s.data("create_identity", json!({}));
    let b = s.data("create_identity", json!({}));
    let (ha, hb) = (
        a["handle"].as_str().unwrap().to_string(),
        b["handle"].as_str().unwrap().to_string(),
    );
    let pk = a["public_identity"]["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let proj = s.data(
        "project_identity",
        json!({"handle": ha, "context": "session-1"}),
    );
    let projection = proj["projection"].as_str().unwrap().to_string();
    let sig = s.data(
        "sign_with_purpose",
        json!({"handle": ha, "purpose": "PLP_PRESENT_V1", "message_b64u": projection}),
    );
    s.data(
        "verify_projection",
        json!({"projection": projection, "context": "session-1", "signature": sig["signature"], "public_key": pk}),
    );
    s.call(
        "sign_with_purpose",
        json!({"handle": ha, "purpose": "nope", "message": "x"}),
    );
    let enc = s.data(
        "sealed_box_encrypt",
        json!({"recipient_handle": ha, "message": "hello"}),
    );
    s.data(
        "sealed_box_decrypt",
        json!({"handle": ha, "sealed_box": enc["sealed_box"]}),
    );
    s.call(
        "sealed_box_decrypt",
        json!({"handle": hb, "sealed_box": enc["sealed_box"]}),
    );
    let d = s.data(
        "delegate",
        json!({"owner_handle": ha, "agent_handle": hb, "audience": "aud", "actions": ["pay"], "max_per_invocation": 5}),
    );
    s.data(
        "verify_delegation",
        json!({"delegation": d["delegation"], "audience": "aud", "action": "pay", "amount": 1, "owner_handle": ha, "agent_handle": hb}),
    );
    s.data(
        "verify_delegation",
        json!({"delegation": d["delegation"], "audience": "aud", "action": "pay", "amount": 6, "owner_handle": ha, "agent_handle": hb}),
    );
}

/// Every tool, for coverage checks.
pub const ALL_TOOLS: [&str; 9] = [
    "identity_info",
    "create_identity",
    "project_identity",
    "sign_with_purpose",
    "verify_projection",
    "sealed_box_encrypt",
    "sealed_box_decrypt",
    "delegate",
    "verify_delegation",
];

/// True if a tool result carries the exact label in its structured content and its text content.
pub fn has_label(result: &Value) -> bool {
    let structured = result["structuredContent"]["label"] == LABEL;
    let text = result["content"]
        .as_array()
        .map(|c| {
            c.iter()
                .any(|x| x["text"].as_str().is_some_and(|t| t.contains(LABEL)))
        })
        .unwrap_or(false);
    structured && text
}

/// Every encoding in which a secret could leak. Full secret plus its first 15 bytes
/// (15 bytes is a whole number of base64 groups, so the prefix has no padding).
pub fn encodings(secret: &[u8]) -> Vec<(String, String)> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let mut out = Vec::new();
    let mut add = |what: &str, b: &[u8]| {
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        out.push((format!("{what} hex"), hex.clone()));
        out.push((format!("{what} HEX"), hex.to_uppercase()));
        out.push((format!("{what} base64"), STANDARD.encode(b)));
        out.push((format!("{what} base64 nopad"), STANDARD_NO_PAD.encode(b)));
        out.push((format!("{what} base64url"), URL_SAFE.encode(b)));
        out.push((format!("{what} base64url nopad"), URL_SAFE_NO_PAD.encode(b)));
        let nums: Vec<String> = b.iter().map(|x| x.to_string()).collect();
        out.push((
            format!("{what} json array"),
            format!("[{}]", nums.join(",")),
        ));
        out.push((
            format!("{what} json array spaced"),
            format!("[{}]", nums.join(", ")),
        ));
    };
    add("full", secret);
    if secret.len() > 15 {
        add("prefix15", &secret[..15]);
    }
    out
}

/// Scan outputs for any held secret in any encoding. Returns one finding per hit.
pub fn scan_for_secrets(outputs: &[Value], secrets: &[Vec<u8>]) -> Vec<String> {
    let mut findings = Vec::new();
    for (i, o) in outputs.iter().enumerate() {
        let text = o.to_string();
        for (j, secret) in secrets.iter().enumerate() {
            for (how, needle) in encodings(secret) {
                if text.contains(&needle) {
                    findings.push(format!("output {i} contains secret {j} as {how}"));
                }
            }
        }
    }
    findings
}

/// JSON keys anywhere in an output that name a secret.
pub fn secret_key_names(v: &Value, found: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let l = k.to_lowercase();
                if ["secret", "private", "seed", "sk", "decapsulation"]
                    .iter()
                    .any(|bad| l == *bad || l.contains(bad) && *bad != "sk")
                {
                    found.push(k.clone());
                }
                secret_key_names(x, found);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| secret_key_names(x, found)),
        _ => {}
    }
}
