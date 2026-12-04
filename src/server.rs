//! The MCP server: tool definitions over the SDK component, pqc-kem and aethel-auth.

use std::sync::Arc;
use std::time::Instant;

use pqc_kem::XWingKeypair;
use rand_core::OsRng;
use rmcp::{
    handler::server::{tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router, ServerHandler,
};
use serde_json::{json, Value};

use crate::brand::*;
use crate::context::{fingerprint, CONTEXT_HASH_LABEL};
use crate::keystore::{KeyEntry, KeyStore};
use crate::output::{b64u, done, refuse};

/// Pinned crate versions (checked against Cargo.lock by a test).
pub const CRATE_VERSIONS: &[(&str, &str)] = &[
    ("aethel-sdk", "0.9.2"),
    ("aethel-core", "0.7.9"),
    ("aethel-auth", "0.4.0"),
    ("pqc-sig", "0.5.3"),
    ("pqc-kem", "0.3.3"),
];

/// What was learned while loading the embedded component at start.
#[derive(Clone, Debug)]
pub struct Startup {
    /// Hash the SDK package declares for the component.
    pub declared_sha256: String,
    /// Hash computed over the embedded bytes at start.
    pub computed_sha256: String,
    /// Time to verify, compile and warm the component, in milliseconds.
    pub load_ms: u128,
}

impl Startup {
    /// Verify the embedded component, compile it once, and warm the registry.
    /// Errors (fail closed) if declared and computed hashes differ.
    pub fn load() -> Result<Self, String> {
        let t = Instant::now();
        let declared = aethel_sdk::artifact::declared_sha256().to_string();
        let computed = aethel_sdk::artifact::sha256_hex(aethel_sdk::artifact::COMPONENT);
        if declared != computed {
            return Err(format!(
                "embedded aethel:core component hash mismatch: declared {declared}, computed {computed}"
            ));
        }
        aethel_sdk::component::shared().map_err(|e| e.to_string())?;
        aethel_sdk::Purpose::registered().map_err(|e| e.to_string())?;
        Ok(Self {
            declared_sha256: declared,
            computed_sha256: computed,
            load_ms: t.elapsed().as_millis(),
        })
    }
}

/// The server.
#[derive(Clone)]
pub struct Server {
    store: Arc<dyn KeyStore>,
    startup: Startup,
    tool_router: ToolRouter<Self>,
}

/// No parameters.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema, Default)]
pub struct NoParams {}

fn algo_identity() -> Value {
    json!({
        "signature": "ML-DSA-65 (FIPS 204), run inside the aethel-sdk embedded aethel:core component",
        "projection": "PLP over Module-LWE, AETHEL-SAAP-LEVEL1 (ring Z_q[X]/(X^256+1), q=8380417, k=4)",
        "kem": "X-Wing (X25519 + ML-KEM-768), pqc-kem 0.3.3",
    })
}

#[tool_router]
impl Server {
    /// Build a server over a key store.
    pub fn new(store: Arc<dyn KeyStore>, startup: Startup) -> Self {
        Self {
            store,
            startup,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "identity_info",
        description = "Public facts about this server: crate versions, algorithms and parameter sets, the embedded component's declared and computed SHA-256, the purposes accepted, the context-hash rule, and the limitations table. No secrets."
    )]
    fn identity_info(&self, Parameters(_): Parameters<NoParams>) -> CallToolResult {
        let tool = "identity_info";
        let declared = aethel_sdk::artifact::declared_sha256();
        let computed = aethel_sdk::artifact::sha256_hex(aethel_sdk::artifact::COMPONENT);
        if declared != computed {
            return refuse(
                tool,
                algo_identity(),
                &[],
                "embedded component hash mismatch: failing closed",
            );
        }
        let purposes: Vec<Value> = match aethel_sdk::Purpose::registered() {
            Ok(list) => list
                .iter()
                .map(
                    |p| json!({"name": p.name(), "purpose": String::from_utf8_lossy(p.as_bytes())}),
                )
                .collect(),
            Err(e) => {
                return refuse(
                    tool,
                    algo_identity(),
                    &[],
                    &format!("could not read purpose registry: {e}"),
                )
            }
        };
        let versions: serde_json::Map<String, Value> = CRATE_VERSIONS
            .iter()
            .map(|(n, v)| (n.to_string(), json!(v)))
            .collect();
        done(
            tool,
            algo_identity(),
            &[LIMIT_MEMORY_ONLY],
            json!({
                "server": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "crates": versions,
                "component": {
                    "declared_sha256": declared,
                    "computed_sha256": computed,
                    "match": true,
                    "core_revision": aethel_sdk::artifact::core_revision(),
                    "canonical_platform": aethel_sdk::artifact::canonical_platform(),
                    "startup_load_ms": self.startup.load_ms,
                },
                "key_persistence": self.store.persistence(),
                "purposes_accepted": purposes,
                "context_hash_rule": format!(
                    "context -> SHA3-256(len(label) as one byte || label || context bytes), label = \"{CONTEXT_HASH_LABEL}\", 32 bytes, applied before the context reaches aethel-core"
                ),
                "binary_encoding": "binary values are base64url without padding; fingerprints are hex",
                "limitations_table": [
                    {"id": "memory-only", "limitation": LIMIT_MEMORY_ONLY},
                    {"id": "timing", "limitation": LIMIT_TIMING},
                    {"id": "context-hash", "limitation": LIMIT_CONTEXT_HASH},
                    {"id": "plp-proof", "limitation": LIMIT_NO_PLP_PROOF},
                    {"id": "kem", "limitation": "Sealed boxes use X-Wing only. The hybrid v1 KEM is not exposed, and there are no raw encapsulate or decapsulate tools."},
                    {"id": "scope", "limitation": "No SAAP or selective disclosure. No tool accepts a seed, phrase or private key, and none returns one."}
                ],
            }),
        )
    }

    #[tool(
        name = "create_identity",
        description = "Create a new identity (ML-DSA-65 signing key and PLP master seed inside the embedded component, plus an X-Wing key for sealed boxes). Returns an opaque handle and public material only. Keys last only while this server runs."
    )]
    fn create_identity(&self, Parameters(_): Parameters<NoParams>) -> CallToolResult {
        let tool = "create_identity";
        let identity = match aethel_sdk::Identity::generate() {
            Ok(i) => i,
            Err(e) => {
                return refuse(
                    tool,
                    algo_identity(),
                    &[LIMIT_TIMING],
                    &format!("identity generation failed: {e}"),
                )
            }
        };
        let kem = match XWingKeypair::generate(&mut OsRng) {
            Ok(k) => k,
            Err(e) => {
                return refuse(
                    tool,
                    algo_identity(),
                    &[LIMIT_TIMING],
                    &format!("X-Wing generation failed: {e}"),
                )
            }
        };
        crate::hooks::record_secret(kem.seed().bytes.as_slice());
        let public_key = identity.public_key().to_vec();
        let multikey = identity.public_key_multibase();
        let kem_pk = kem.public_key().0;
        let handle = self.store.insert(KeyEntry { identity, kem });
        done(
            tool,
            algo_identity(),
            &[LIMIT_MEMORY_ONLY, LIMIT_TIMING],
            json!({
                "handle": handle,
                "public_identity": {
                    "public_key": multikey,
                    "public_key_fingerprint": fingerprint(&public_key),
                    "kem_public_key": b64u(&kem_pk),
                },
                "note": "Keys last only while this server runs. The handle is meaningless after a restart.",
            }),
        )
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(SERVER_NAME, SERVER_VERSION))
            .with_instructions(format!(
                "0x307 crate tools. {LABEL}. Keys are generated and held by this server in memory only; tools take and return handles and public material. Call identity_info first."
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CRATE_VERSIONS must match what Cargo.lock actually pins.
    #[test]
    fn reported_versions_match_cargo_lock() {
        let lock = include_str!("../Cargo.lock");
        for (name, version) in CRATE_VERSIONS {
            let needle = format!("name = \"{name}\"\nversion = \"{version}\"");
            assert!(
                lock.contains(&needle),
                "{name} {version} not pinned in Cargo.lock"
            );
        }
    }

    #[test]
    fn startup_verifies_embedded_component() {
        let s = Startup::load().expect("component verifies");
        assert_eq!(s.declared_sha256, s.computed_sha256);
    }
}
