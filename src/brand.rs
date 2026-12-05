//! Names and fixed strings. Everything that carries the product name or a
//! binding label lives here, so renaming the crate is one Cargo.toml edit plus
//! the plugin folder and README.

/// Server name reported over MCP. Follows the package name in Cargo.toml.
pub const SERVER_NAME: &str = env!("CARGO_PKG_NAME");
/// Server version reported over MCP.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The exact label every tool result carries.
pub const LABEL: &str = "development use; AI-reviewed, fuzzed, scanned; not a third-party audit";

/// Limitation carried by `project_identity` and `verify_projection`.
pub const LIMIT_CONTEXT_HASH: &str = "Contexts are hashed to 32 bytes with SHA3-256 under the label \"0x307-mcp/context/v1\" before they reach aethel-core, because aethel-core 0.7.x truncates or zero-pads contexts to 32 bytes. This is a wrapper-level fix, not a library change.";

/// Limitation carried by `project_identity`, `sign_with_purpose` and `create_identity`.
pub const LIMIT_TIMING: &str = "PLP sampling and signing are not yet timing-tested; use on development machines with test keys";

/// Limitation carried by every tool that touches keys.
pub const LIMIT_MEMORY_ONLY: &str =
    "Keys live in server memory only and are lost when the server exits.";

/// Limitation carried by `project_identity` and `verify_projection`.
pub const LIMIT_PLP_PROOF: &str = "The PLP zero-knowledge proof shows that whoever made the projection holds the master secret behind it, at this context. A projection is unlinkable to the identity's public key by design, so the proof alone does not say which public key is behind it. To bind a projection to a public key, also check an ML-DSA-65 signature over it under PLP_PRESENT_V1.";
