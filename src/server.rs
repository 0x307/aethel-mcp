//! The MCP server: tool definitions over the SDK component, pqc-kem and aethel-auth.

use std::sync::Arc;
use std::time::Instant;

use pqc_kem::fips203::XWingPublicKey;
use pqc_kem::XWingKeypair;
use rand_core::OsRng;
use rmcp::{
    handler::server::{tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router, ServerHandler,
};
use serde_json::{json, Value};

use crate::brand::*;
use crate::context::{fingerprint, hex};
use crate::keystore::{KeyEntry, KeyStore};
use crate::output::{b64u, done, refuse, unb64u};
use crate::refs::PublicRefs;

/// Pinned crate versions (checked against Cargo.lock by a test).
pub const CRATE_VERSIONS: &[(&str, &str)] = &[
    ("aethel-sdk", "0.10.0"),
    ("aethel-core", "0.8.0"),
    ("aethel-auth", "0.5.0"),
    ("pqc-sig", "0.6.0"),
    ("pqc-kem", "0.4.0"),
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
    refs: Arc<PublicRefs>,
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
        "kem": "X-Wing (X25519 + ML-KEM-768), pqc-kem 0.4.0",
    })
}

type Res<T> = Result<T, String>;
/// Projection bytes, tag and salt.
type ProjectionParts = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

fn algo_plp() -> Value {
    json!({
        "projection": "PLP over Module-LWE, AETHEL-SAAP-LEVEL1 (ring Z_q[X]/(X^256+1), q=8380417, k=4), in the aethel-sdk embedded component",
        "signature": "ML-DSA-65 (FIPS 204), purpose carried as the FIPS 204 context string",
        "context": "the context string's bytes, hashed whole into a 32-byte tag by aethel-core",
    })
}

fn algo_sign() -> Value {
    json!({"signature": "ML-DSA-65 (FIPS 204), purpose carried as the FIPS 204 context string, deterministic variant"})
}

/// The purpose that `verify_projection` checks the signature under.
const PRESENT_PURPOSE: &str = "PLP_PRESENT_V1";
/// Ring modulus q, for the structural coefficient check.
const MODULUS_Q: u32 = 8_380_417;
/// Length of the aethel-plp-2 envelope header: magic (4), version (1), kind (1), body length (4).
const WIRE_HEADER_LEN: usize = 10;

/// Resolve a registered purpose by constant name or by purpose string.
/// Anything else is unknown and refused.
fn resolve_purpose(name: &str) -> Result<aethel_sdk::Purpose, String> {
    let registry = aethel_sdk::Purpose::registered()
        .map_err(|e| format!("purpose registry unavailable: {e}"))?;
    registry
        .iter()
        .find(|p| p.name() == name || p.as_bytes() == name.as_bytes())
        .cloned()
        .ok_or_else(|| format!("unknown purpose {name:?}: only purposes in aethel-core's registry are accepted (see identity_info)"))
}

fn message_bytes(text: &Option<String>, b64: &Option<String>) -> Result<Vec<u8>, String> {
    match (text, b64) {
        (Some(_), Some(_)) => Err("give either message or message_b64u, not both".into()),
        (Some(t), None) => Ok(t.as_bytes().to_vec()),
        (None, Some(b)) => unb64u(b),
        (None, None) => Err("give message (text) or message_b64u (base64url bytes)".into()),
    }
}

impl Server {
    /// A value given either as base64url or as a reference from an earlier
    /// result. `Ok(None)` when neither was given.
    fn value_or_ref(
        &self,
        name: &str,
        value: &Option<String>,
        reference: &Option<String>,
    ) -> Result<Option<Vec<u8>>, String> {
        match (value, reference) {
            (Some(_), Some(_)) => Err(format!("give {name} or {name}_ref, not both")),
            (Some(v), None) => unb64u(v).map(Some).map_err(|e| format!("{name}: {e}")),
            (None, Some(r)) => self.refs.get(r).map(Some).ok_or_else(|| {
                format!("{name}_ref {r:?} is not held by this server (unknown, or dropped after {} newer values)", crate::refs::CAPACITY)
            }),
            (None, None) => Ok(None),
        }
    }

    /// Public key for a handle or a Multikey string.
    fn resolve_public_key(
        &self,
        handle: &Option<String>,
        public_key: &Option<String>,
    ) -> Result<Vec<u8>, String> {
        match (handle, public_key) {
            (Some(h), None) => {
                let mut out = None;
                let found = self
                    .store
                    .with_entry(h, &mut |e| out = Some(e.identity.public_key().to_vec()));
                if !found {
                    return Err(format!("unknown handle {h:?}"));
                }
                out.ok_or_else(|| "handle lookup failed".to_string())
            }
            (None, Some(pk)) => aethel_sdk::public_key_from_multibase(pk)
                .map(|k| k.as_bytes().to_vec())
                .map_err(|e| format!("public_key is not an ML-DSA-65 Multikey: {e}")),
            _ => Err("give exactly one of handle or public_key".into()),
        }
    }
}

/// Parameters for `project_identity`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ProjectParams {
    /// Handle returned by create_identity.
    pub handle: String,
    /// Context string, for example a site or session name. The library hashes the whole of it.
    pub context: String,
}

/// Parameters for `sign_with_purpose`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SignParams {
    /// Handle returned by create_identity.
    pub handle: String,
    /// A purpose from aethel-core's registry, by name (for example PLP_PRESENT_V1) or purpose string. See identity_info.
    pub purpose: String,
    /// Message as text. Give this or message_b64u.
    pub message: Option<String>,
    /// Message as base64url bytes. Give one of message, message_b64u or message_ref.
    pub message_b64u: Option<String>,
    /// Reference to a value an earlier tool returned (for example projection_ref from project_identity), signed as its bytes. Give one of message, message_b64u or message_ref.
    pub message_ref: Option<String>,
}

/// Parameters for `verify_projection`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct VerifyProjectionParams {
    /// Projection bytes, base64url, as returned by project_identity. Give this or projection_ref.
    pub projection: Option<String>,
    /// projection_ref from project_identity, instead of the projection bytes.
    pub projection_ref: Option<String>,
    /// The context string the projection is claimed to be for. Use your own value, not one the sender gave you.
    pub context: String,
    /// PLP zero-knowledge proof for this projection, base64url (from project_identity). Give this, a signature, or both.
    pub proof: Option<String>,
    /// proof_ref from project_identity, instead of the proof bytes.
    pub proof_ref: Option<String>,
    /// ML-DSA-65 signature over the projection bytes under purpose PLP_PRESENT_V1, base64url (from sign_with_purpose). Give this, a proof, or both.
    pub signature: Option<String>,
    /// signature_ref from sign_with_purpose, instead of the signature bytes.
    pub signature_ref: Option<String>,
    /// Signer's public key as a Multikey (from create_identity). Needed with a signature: give this or handle.
    pub public_key: Option<String>,
    /// Handle to look the public key up from. Needed with a signature: give this or public_key.
    pub handle: Option<String>,
}

fn algo_seal() -> Value {
    json!({
        "kem": "X-Wing (X25519 + ML-KEM-768), draft-connolly-cfrg-xwing-kem, pqc-kem 0.4.0 (not the hybrid v1 KEM)",
        "aead": "XChaCha20-Poly1305, key from HKDF-SHA256 over the KEM shared secret",
        "construction": "pqc-kem sealed box",
    })
}

/// HKDF context for every sealed box this server makes.
const SEAL_CONTEXT: &[u8] = b"0x307-mcp/sealed-box/v1";

/// Parameters for `sealed_box_encrypt`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SealParams {
    /// Handle whose X-Wing public key is the recipient. Give this or recipient_kem_public_key.
    pub recipient_handle: Option<String>,
    /// Recipient X-Wing public key, base64url (kem_public_key from create_identity).
    pub recipient_kem_public_key: Option<String>,
    /// Plaintext as text. Give this or message_b64u.
    pub message: Option<String>,
    /// Plaintext as base64url bytes. Give this or message.
    pub message_b64u: Option<String>,
    /// Optional associated data, authenticated but not encrypted. Decrypt must supply the same value.
    pub aad: Option<String>,
}

/// Parameters for `sealed_box_decrypt`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct OpenParams {
    /// Handle of the recipient.
    pub handle: String,
    /// The sealed_box object returned by sealed_box_encrypt.
    pub sealed_box: Value,
    /// The associated data given at encryption, if any.
    pub aad: Option<String>,
}

fn algo_delegation() -> Value {
    json!({
        "delegation": "aethel-auth 0.5.0 delegation: bounded authority granted by an owner key to an agent key for one audience",
        "signature": "ML-DSA-65 (FIPS 204), purpose aethel-auth/delegation/v1, signed inside the aethel-sdk embedded component",
        "verification": "aethel-auth 0.5.0 authorise (native Rust, public data only); pure ML-DSA-65, hybrid delegations are refused",
    })
}

/// Longest delegation this tool will issue.
const MAX_DELEGATION_SECS: u64 = 30 * 24 * 3600;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn auth_reason(e: &aethel_auth::AuthError) -> String {
    use aethel_auth::AuthError as E;
    match e {
        E::AudienceMismatch => "the delegation is for a different audience",
        E::Expired => "the delegation has expired",
        E::StaleOrFutureProof => "the delegation is not yet valid, or its window does not cover now",
        E::BadSignature => "the delegation's signature does not verify (altered, or not signed by the stated owner)",
        E::NotDelegated => "the request is outside what was delegated: wrong agent, action not listed, or amount over the per-invocation bound",
        E::NotAuthorised => "the delegation was not issued by the owner you named",
        E::Revoked => "the owner or agent key is revoked",
        E::Malformed => "the delegation could not be parsed",
        E::AlgorithmNotAccepted => "the delegation uses a signature algorithm this server does not accept",
        _ => "refused",
    }
    .to_string()
}

/// Parameters for `delegate`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DelegateParams {
    /// Handle of the owner who grants authority.
    pub owner_handle: String,
    /// Handle of the agent that receives authority. Give this or agent_public_key.
    pub agent_handle: Option<String>,
    /// Agent public key as a Multikey. Give this or agent_handle.
    pub agent_public_key: Option<String>,
    /// The relying party this delegation is for, for example a service URL.
    pub audience: String,
    /// Actions the agent may take, for example ["transfer"]. The server only checks membership.
    pub actions: Vec<String>,
    /// Largest amount allowed in a single request. Without it, any request that carries an amount is refused.
    pub max_per_invocation: Option<u64>,
    /// How long the delegation lasts, in seconds from now. Default 3600, at most 30 days.
    pub valid_for_secs: Option<u64>,
}

/// Parameters for `verify_delegation`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct VerifyDelegationParams {
    /// Delegation bytes, base64url, as returned by delegate.
    pub delegation: String,
    /// The audience you are checking for.
    pub audience: String,
    /// The action the agent is attempting.
    pub action: String,
    /// The amount in the request, if any.
    pub amount: Option<u64>,
    /// Owner you recognise, by handle. Give this or owner_public_key.
    pub owner_handle: Option<String>,
    /// Owner you recognise, as a Multikey. Give this or owner_handle.
    pub owner_public_key: Option<String>,
    /// The agent making the request, by handle. Give this or agent_public_key.
    pub agent_handle: Option<String>,
    /// The agent making the request, as a Multikey. Give this or agent_handle.
    pub agent_public_key: Option<String>,
    /// Check as of this Unix time instead of now.
    pub now_unix: Option<u64>,
}

#[tool_router]
impl Server {
    /// Build a server over a key store.
    pub fn new(store: Arc<dyn KeyStore>, startup: Startup) -> Self {
        Self {
            store,
            refs: Arc::new(PublicRefs::default()),
            startup,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "identity_info",
        description = "Public facts about this server: crate versions, algorithms and parameter sets, the embedded component's declared and computed SHA-256, the purposes accepted, the context rule, and the limitations table. No secrets."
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
                "context_rule": "the context string's bytes reach the library unchanged; aethel-core hashes all of them into the 32-byte tag, so your own code can verify with the same string",
                "binary_encoding": "binary values are base64url without padding; fingerprints are hex",
                "limitations_table": [
                    {"id": "memory-only", "limitation": LIMIT_MEMORY_ONLY},
                    {"id": "timing", "limitation": LIMIT_TIMING},
                    {"id": "plp-proof", "limitation": LIMIT_PLP_PROOF},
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
        crate::hooks::record_secret(kem.seed().as_bytes());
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
    #[tool(
        name = "project_identity",
        description = "Project an identity at a context (PLP) and prove it. The whole context string is bound into the projection. Returns the projection and its zero-knowledge ownership proof (both public) and the context tag. The randomness stays inside the component."
    )]
    fn project_identity(&self, Parameters(p): Parameters<ProjectParams>) -> CallToolResult {
        let tool = "project_identity";
        let limits = [LIMIT_PLP_PROOF, LIMIT_TIMING];
        let context = p.context.as_bytes();
        let mut result: Option<Res<ProjectionParts>> = None;
        let found = self.store.with_entry(&p.handle, &mut |e| {
            result = Some(match e.identity.project_and_prove_at(context) {
                Ok(pp) => Ok((
                    pp.projection_bytes().to_vec(),
                    pp.proof_bytes().to_vec(),
                    pp.projection().tau().to_vec(),
                    pp.projection().salt().to_vec(),
                )),
                Err(err) => Err(format!("projection or proof failed: {err}")),
            });
        });
        if !found {
            return refuse(
                tool,
                algo_plp(),
                &limits,
                &format!("unknown handle {:?}", p.handle),
            );
        }
        match result {
            Some(Ok((bytes, proof, ptau, salt))) => done(
                tool,
                algo_plp(),
                &limits,
                json!({
                    "projection": b64u(&bytes),
                    "projection_ref": self.refs.put("projection", &bytes),
                    "proof": b64u(&proof),
                    "proof_ref": self.refs.put("proof", &proof),
                    "tau": hex(&ptau),
                    "salt": hex(&salt),
                    "note": "A fresh projection at the same context has a different salt. verify_projection checks the proof. To also bind this projection to the identity's public key, call sign_with_purpose with purpose PLP_PRESENT_V1 and message_ref set to projection_ref. Pass the *_ref values between tools instead of copying the long base64url strings.",
                }),
            ),
            Some(Err(e)) => refuse(tool, algo_plp(), &limits, &e),
            None => refuse(tool, algo_plp(), &limits, "projection did not run"),
        }
    }

    #[tool(
        name = "sign_with_purpose",
        description = "ML-DSA-65 signature over a message under a purpose from aethel-core's registered purpose list. Unknown purposes are refused. Returns the signature and the signer's public key fingerprint."
    )]
    fn sign_with_purpose(&self, Parameters(p): Parameters<SignParams>) -> CallToolResult {
        let tool = "sign_with_purpose";
        let limits = [LIMIT_TIMING];
        let purpose = match resolve_purpose(&p.purpose) {
            Ok(x) => x,
            Err(e) => return refuse(tool, algo_sign(), &limits, &e),
        };
        let message = match (&p.message_ref, &p.message, &p.message_b64u) {
            (Some(r), None, None) => match self.value_or_ref("message", &None, &Some(r.clone())) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    return refuse(
                        tool,
                        algo_sign(),
                        &limits,
                        "message_ref resolved to nothing",
                    )
                }
                Err(e) => return refuse(tool, algo_sign(), &limits, &e),
            },
            (Some(_), _, _) => {
                return refuse(
                    tool,
                    algo_sign(),
                    &limits,
                    "give one of message, message_b64u or message_ref",
                )
            }
            (None, _, _) => match message_bytes(&p.message, &p.message_b64u) {
                Ok(m) => m,
                Err(e) => return refuse(tool, algo_sign(), &limits, &e),
            },
        };
        let mut result: Option<Res<(Vec<u8>, Vec<u8>)>> = None;
        let found = self.store.with_entry(&p.handle, &mut |e| {
            result = Some(
                e.identity
                    .sign_with_purpose(&purpose, &message)
                    .map(|sig| (sig, e.identity.public_key().to_vec()))
                    .map_err(|err| format!("signing failed: {err}")),
            );
        });
        if !found {
            return refuse(
                tool,
                algo_sign(),
                &limits,
                &format!("unknown handle {:?}", p.handle),
            );
        }
        match result {
            Some(Ok((sig, pk))) => done(
                tool,
                algo_sign(),
                &limits,
                json!({
                    "signature": b64u(&sig),
                    "signature_ref": self.refs.put("signature", &sig),
                    "purpose": purpose.name(),
                    "purpose_string": String::from_utf8_lossy(purpose.as_bytes()),
                    "public_key_fingerprint": fingerprint(&pk),
                }),
            ),
            Some(Err(e)) => refuse(tool, algo_sign(), &limits, &e),
            None => refuse(tool, algo_sign(), &limits, "signing did not run"),
        }
    }

    #[tool(
        name = "verify_projection",
        description = "Check a projection against a context. Give its PLP zero-knowledge proof (from project_identity), an ML-DSA-65 signature over it under PLP_PRESENT_V1 with the signer's public key or handle, or both. The context must be the same string given to project_identity. Returns valid or invalid with a reason, and which checks ran."
    )]
    fn verify_projection(
        &self,
        Parameters(p): Parameters<VerifyProjectionParams>,
    ) -> CallToolResult {
        let tool = "verify_projection";
        let limits = [LIMIT_PLP_PROOF];
        let projection = match self.value_or_ref("projection", &p.projection, &p.projection_ref) {
            Ok(Some(b)) => b,
            Ok(None) => {
                return refuse(
                    tool,
                    algo_plp(),
                    &limits,
                    "give projection or projection_ref",
                )
            }
            Err(e) => return refuse(tool, algo_plp(), &limits, &e),
        };
        let proof = match self.value_or_ref("proof", &p.proof, &p.proof_ref) {
            Ok(x) => x,
            Err(e) => return refuse(tool, algo_plp(), &limits, &e),
        };
        let signature = match self.value_or_ref("signature", &p.signature, &p.signature_ref) {
            Ok(x) => x,
            Err(e) => return refuse(tool, algo_plp(), &limits, &e),
        };
        if proof.is_none() && signature.is_none() {
            return refuse(
                tool,
                algo_plp(),
                &limits,
                "give a proof, a signature, or both: with neither there is nothing to check",
            );
        }
        let pk = if signature.is_some() {
            match self.resolve_public_key(&p.handle, &p.public_key) {
                Ok(k) => Some(k),
                Err(e) => return refuse(tool, algo_plp(), &limits, &e),
            }
        } else {
            None
        };

        // Each check is None when it did not run, Some(result) when it did.
        let mut proof_valid: Option<bool> = None;
        let mut sig_valid: Option<bool> = None;
        let verdict = |valid: bool,
                       reason: &str,
                       well_formed: bool,
                       bound: bool,
                       proof_valid: Option<bool>,
                       sig_valid: Option<bool>| {
            done(
                tool,
                algo_plp(),
                &limits,
                json!({
                    "valid": valid,
                    "reason": reason,
                    "checks": {
                        "well_formed": well_formed,
                        "context_bound": bound,
                        "plp_proof_checked": proof_valid.is_some(),
                        "plp_proof_valid": proof_valid,
                        "signature_checked": sig_valid.is_some(),
                        "signature_valid": sig_valid,
                    },
                }),
            )
        };

        // aethel-plp-2 wire form: a 10-byte header, then tau, salt and the
        // coefficients. aethel-core's decoder checks the header and lengths;
        // the coefficient range check is ours.
        let expected_body = aethel_sdk::identity::PROJECTION_COEFFICIENTS * 4 + 64;
        let decoded = aethel_core::wire::decode_projection(&projection).ok();
        let well_formed = decoded.is_some()
            && projection.len() == WIRE_HEADER_LEN + expected_body
            && projection[WIRE_HEADER_LEN + 64..]
                .chunks_exact(4)
                .all(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) < MODULUS_Q);
        let Some(decoded) = decoded.filter(|_| well_formed) else {
            return verdict(
                false,
                "projection is not a well-formed aethel-plp-2 projection (use the projection from project_identity)",
                false,
                false,
                None,
                None,
            );
        };
        let context = p.context.as_bytes();
        let bound = decoded.tau[..] == aethel_core::plp::derive_context_tag(context)[..];
        if !bound {
            return verdict(
                false,
                "context mismatch: the projection is bound to a different context",
                true,
                false,
                None,
                None,
            );
        }
        if let Some(proof) = &proof {
            match aethel_sdk::verify_projection_proof(&projection, proof, context) {
                Ok(v) => proof_valid = Some(v),
                Err(_) => proof_valid = Some(false),
            }
        }
        if let (Some(sig), Some(pk)) = (&signature, &pk) {
            let purpose = match resolve_purpose(PRESENT_PURPOSE) {
                Ok(x) => x,
                Err(e) => return refuse(tool, algo_plp(), &limits, &e),
            };
            match aethel_sdk::verify_with_purpose(pk, &purpose, &projection, sig) {
                Ok(v) => sig_valid = Some(v),
                Err(e) => {
                    return refuse(
                        tool,
                        algo_plp(),
                        &limits,
                        &format!("signature could not be checked: {e}"),
                    )
                }
            }
        }
        let all_ran_passed = proof_valid.unwrap_or(true) && sig_valid.unwrap_or(true);
        let reason = match (proof_valid, sig_valid) {
            (Some(true), Some(true)) => "projection is well formed and bound to this context; the zero-knowledge proof verifies, and the signature under PLP_PRESENT_V1 verifies for this key",
            (Some(true), None) => "projection is well formed and bound to this context, and the zero-knowledge proof verifies. No signature was given, so this does not say which public key is behind it",
            (None, Some(true)) => "projection is well formed, bound to this context, and signed by this key under PLP_PRESENT_V1. No proof was given, so ownership of the projection was not proven",
            (Some(false), _) => "the zero-knowledge proof does not verify for this projection and context",
            (_, Some(false)) => "signature does not verify for this key, projection and purpose",
            (None, None) => "nothing was checked",
        };
        verdict(all_ran_passed, reason, true, true, proof_valid, sig_valid)
    }
    #[tool(
        name = "sealed_box_encrypt",
        description = "Encrypt a message to an X-Wing public key (a handle's, or one you supply) with a pqc-kem sealed box. Returns the sealed box. No shared secret is returned."
    )]
    fn sealed_box_encrypt(&self, Parameters(p): Parameters<SealParams>) -> CallToolResult {
        let tool = "sealed_box_encrypt";
        let limits: [&str; 0] = [];
        let message = match message_bytes(&p.message, &p.message_b64u) {
            Ok(m) => m,
            Err(e) => return refuse(tool, algo_seal(), &limits, &e),
        };
        let pk_bytes: Vec<u8> = match (&p.recipient_handle, &p.recipient_kem_public_key) {
            (Some(h), None) => {
                let mut out = None;
                if !self
                    .store
                    .with_entry(h, &mut |e| out = Some(e.kem.public_key().0.to_vec()))
                {
                    return refuse(tool, algo_seal(), &limits, &format!("unknown handle {h:?}"));
                }
                out.unwrap_or_default()
            }
            (None, Some(k)) => match unb64u(k) {
                Ok(b) => b,
                Err(e) => {
                    return refuse(
                        tool,
                        algo_seal(),
                        &limits,
                        &format!("recipient_kem_public_key: {e}"),
                    )
                }
            },
            _ => {
                return refuse(
                    tool,
                    algo_seal(),
                    &limits,
                    "give exactly one of recipient_handle or recipient_kem_public_key",
                )
            }
        };
        let arr: [u8; 1216] = match pk_bytes.try_into() {
            Ok(a) => a,
            Err(_) => {
                return refuse(
                    tool,
                    algo_seal(),
                    &limits,
                    "an X-Wing public key is exactly 1216 bytes",
                )
            }
        };
        let aad = p.aad.clone().unwrap_or_default();
        match pqc_kem::aead_wrap::seal_xwing(
            &mut OsRng,
            &XWingPublicKey(arr),
            SEAL_CONTEXT,
            aad.as_bytes(),
            &message,
        ) {
            Ok(boxed) => match serde_json::to_value(&boxed) {
                Ok(v) => done(
                    tool,
                    algo_seal(),
                    &limits,
                    json!({"sealed_box": v, "recipient_kem_public_key_fingerprint": fingerprint(&arr)}),
                ),
                Err(e) => refuse(
                    tool,
                    algo_seal(),
                    &limits,
                    &format!("could not encode sealed box: {e}"),
                ),
            },
            Err(e) => refuse(tool, algo_seal(), &limits, &format!("sealing failed: {e}")),
        }
    }

    #[tool(
        name = "sealed_box_decrypt",
        description = "Open a sealed box with a handle's X-Wing key. Returns the plaintext only. Fails if the box was sealed to a different handle, was altered, or the associated data differs."
    )]
    fn sealed_box_decrypt(&self, Parameters(p): Parameters<OpenParams>) -> CallToolResult {
        let tool = "sealed_box_decrypt";
        let limits = [LIMIT_MEMORY_ONLY];
        let boxed: pqc_kem::aead_wrap::SealedBox =
            match serde_json::from_value(p.sealed_box.clone()) {
                Ok(b) => b,
                Err(e) => {
                    return refuse(
                        tool,
                        algo_seal(),
                        &limits,
                        &format!("sealed_box is not a sealed box object: {e}"),
                    )
                }
            };
        let aad = p.aad.clone().unwrap_or_default();
        let mut result: Option<Res<Vec<u8>>> = None;
        let found = self.store.with_entry(&p.handle, &mut |e| {
            result = Some(
                pqc_kem::aead_wrap::open_xwing(&e.kem, &boxed, SEAL_CONTEXT, aad.as_bytes())
                    .map(|z| z.to_vec())
                    .map_err(|_| "could not open the sealed box with this handle (wrong recipient, altered box, or different aad)".to_string()),
            );
        });
        if !found {
            return refuse(
                tool,
                algo_seal(),
                &limits,
                &format!("unknown handle {:?}", p.handle),
            );
        }
        match result {
            Some(Ok(plain)) => {
                let plain = zeroize::Zeroizing::new(plain);
                match std::str::from_utf8(&plain) {
                    Ok(t) => done(
                        tool,
                        algo_seal(),
                        &limits,
                        json!({"plaintext": t, "plaintext_encoding": "utf8"}),
                    ),
                    Err(_) => done(
                        tool,
                        algo_seal(),
                        &limits,
                        json!({"plaintext": b64u(&plain), "plaintext_encoding": "base64url"}),
                    ),
                }
            }
            Some(Err(e)) => refuse(tool, algo_seal(), &limits, &e),
            None => refuse(tool, algo_seal(), &limits, "decryption did not run"),
        }
    }
    #[tool(
        name = "delegate",
        description = "An owner handle grants an agent bounded authority (aethel-auth delegation): a list of allowed actions, an optional per-request amount ceiling, an audience, and an expiry. Returns the signed delegation."
    )]
    fn delegate(&self, Parameters(p): Parameters<DelegateParams>) -> CallToolResult {
        let tool = "delegate";
        let limits = [LIMIT_MEMORY_ONLY, LIMIT_TIMING];
        if p.actions.is_empty() || p.actions.iter().any(|a| a.is_empty()) {
            return refuse(
                tool,
                algo_delegation(),
                &limits,
                "actions must be a non-empty list of non-empty strings",
            );
        }
        let valid_for = p.valid_for_secs.unwrap_or(3600);
        if valid_for == 0 || valid_for > MAX_DELEGATION_SECS {
            return refuse(
                tool,
                algo_delegation(),
                &limits,
                "valid_for_secs must be between 1 and 2592000 (30 days)",
            );
        }
        let agent_pk = match self.resolve_public_key(&p.agent_handle, &p.agent_public_key) {
            Ok(k) => k,
            Err(e) => return refuse(tool, algo_delegation(), &limits, &format!("agent: {e}")),
        };
        let purpose = match aethel_sdk::Purpose::registered().map(|r| {
            r.iter()
                .find(|x| x.as_bytes() == aethel_auth::purposes::AUTH_DELEGATION_V1)
                .cloned()
        }) {
            Ok(Some(x)) => x,
            _ => {
                return refuse(
                    tool,
                    algo_delegation(),
                    &limits,
                    "aethel-auth delegation purpose is not in the component's registry",
                )
            }
        };
        let now = now_unix();
        let mut result: Option<Res<aethel_auth::Delegation>> = None;
        let found = self.store.with_entry(&p.owner_handle, &mut |e| {
            let mut d = aethel_auth::Delegation {
                alg: aethel_auth::Algorithm::MlDsa65,
                principal_key: e.identity.public_key().to_vec(),
                delegate_key: agent_pk.clone(),
                audience: p.audience.as_bytes().to_vec(),
                bounds: aethel_auth::Bounds {
                    actions: p.actions.iter().map(|a| a.as_bytes().to_vec()).collect(),
                    max_per_invocation: p.max_per_invocation.map(u128::from),
                    ..Default::default()
                },
                not_before: now,
                expires_at: now + valid_for,
                signature: Vec::new(),
            };
            result = Some(
                match e.identity.sign_with_purpose(&purpose, &d.signing_input()) {
                    Ok(sig) => {
                        d.signature = sig;
                        Ok(d)
                    }
                    Err(err) => Err(format!("signing failed: {err}")),
                },
            );
        });
        if !found {
            return refuse(
                tool,
                algo_delegation(),
                &limits,
                &format!("unknown owner_handle {:?}", p.owner_handle),
            );
        }
        match result {
            Some(Ok(d)) => done(
                tool,
                algo_delegation(),
                &limits,
                json!({
                    "delegation": b64u(&d.to_bytes()),
                    "delegation_id": hex(&d.id()),
                    "owner_public_key_fingerprint": fingerprint(&d.principal_key),
                    "agent_public_key_fingerprint": fingerprint(&d.delegate_key),
                    "audience": p.audience,
                    "actions": p.actions,
                    "max_per_invocation": p.max_per_invocation,
                    "not_before_unix": d.not_before,
                    "expires_at_unix": d.expires_at,
                }),
            ),
            Some(Err(e)) => refuse(tool, algo_delegation(), &limits, &e),
            None => refuse(tool, algo_delegation(), &limits, "delegation did not run"),
        }
    }

    #[tool(
        name = "verify_delegation",
        description = "Check a delegation for a request: the owner you recognise signed it, it is live and for this audience, and this agent may take this action at this amount. Returns authorised or refused with the reason, plus any obligations left to the relying party."
    )]
    fn verify_delegation(
        &self,
        Parameters(p): Parameters<VerifyDelegationParams>,
    ) -> CallToolResult {
        let tool = "verify_delegation";
        let limits: [&str; 0] = [];
        let bytes = match unb64u(&p.delegation) {
            Ok(b) => b,
            Err(e) => {
                return refuse(
                    tool,
                    algo_delegation(),
                    &limits,
                    &format!("delegation: {e}"),
                )
            }
        };
        let owner = match self.resolve_public_key(&p.owner_handle, &p.owner_public_key) {
            Ok(k) => k,
            Err(e) => return refuse(tool, algo_delegation(), &limits, &format!("owner: {e}")),
        };
        let agent = match self.resolve_public_key(&p.agent_handle, &p.agent_public_key) {
            Ok(k) => k,
            Err(e) => return refuse(tool, algo_delegation(), &limits, &format!("agent: {e}")),
        };
        let verdict = |authorised: bool, reason: &str, extra: Value| {
            let mut data = json!({"authorised": authorised, "reason": reason});
            if let (Value::Object(d), Value::Object(x)) = (&mut data, extra) {
                d.extend(x);
            }
            done(tool, algo_delegation(), &limits, data)
        };
        let delegation = match aethel_auth::Delegation::from_bytes(&bytes) {
            Ok(d) => d,
            Err(e) => return verdict(false, &auth_reason(&e), json!({})),
        };
        let no_keys: Vec<Vec<u8>> = Vec::new();
        let no_delegations: Vec<[u8; 32]> = Vec::new();
        match aethel_auth::authorise(
            &delegation,
            p.audience.as_bytes(),
            &[owner],
            &no_keys,
            &no_delegations,
            &agent,
            p.action.as_bytes(),
            p.amount.map(u128::from),
            p.now_unix.unwrap_or_else(now_unix),
            // Hybrid is opt-in in aethel-auth; this server issues and takes pure ML-DSA-65.
            false,
        ) {
            Ok(ob) => verdict(
                true,
                "authorised",
                json!({
                    "delegation_id": hex(&delegation.id()),
                    "obligations": {
                        "cumulative_ceiling": ob.cumulative_ceiling.map(|c| c.to_string()),
                        "window_secs": ob.window_secs,
                        "human_approval_required": ob.human_approval_required,
                    },
                }),
            ),
            Err(e) => verdict(false, &auth_reason(&e), json!({})),
        }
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
