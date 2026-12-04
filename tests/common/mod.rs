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
