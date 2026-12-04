# aethel-mcp

A local MCP server that lets developers try the published 0x307 crates from inside Claude. Claude launches it over stdio and the tools appear in the conversation.

**development use; AI-reviewed, fuzzed, scanned; not a third-party audit**

Use it on a development machine with test keys. It is a way to try the crates, not a place to keep real keys.

`aethel-mcp` is a working name. The name lives in `Cargo.toml` (package and binary), `plugin/0x307/.mcp.json` and this file.

## Keys last only while the server runs

The server generates keys and holds them in process memory behind a small `KeyStore` trait. Nothing is written to disk and there is no key file format. When the server exits, every handle stops working. Persistent keys will come from the aethel-keys crate once it is published, behind the same trait.

Tools take and return an opaque handle (for example `key-3f9a1c0b7d42`) plus public material. No tool accepts a seed, phrase or private key, and none returns a private key, a seed or a raw KEM shared secret.

## Install

1. Install the server (needs Rust 1.95 or newer, because aethel-sdk embeds a WebAssembly runtime):

   ```
   cargo install aethel-mcp
   ```

   Until it is published, from a checkout: `cargo install --path .`

2. Add the plugin folder as a local marketplace and install the plugin:

   ```
   claude plugin marketplace add ./plugin
   claude plugin install 0x307@0x307-plugins
   ```

   The plugin's `.mcp.json` runs `aethel-mcp` from your `PATH`, so `cargo install` must have put it there (`~/.cargo/bin`).

3. In a session, ask Claude to call `identity_info`.

## Tools

| Tool | Crate and primitive | Takes | Returns |
|---|---|---|---|
| `identity_info` | aethel-sdk artifact check, all crates | nothing | versions, algorithms, component SHA-256 (declared and computed), purposes, context rule, limitations |
| `create_identity` | aethel-sdk `Identity::generate` (ML-DSA-65 and PLP seed inside the embedded component); pqc-kem `XWingKeypair` | nothing | handle, public key (Multikey), fingerprint, X-Wing public key |
| `project_identity` | aethel-sdk `Identity::project_at` (PLP) | handle, context | projection, context hash, tag, salt |
| `sign_with_purpose` | aethel-sdk `Identity::sign_with_purpose` (ML-DSA-65, FIPS 204 context) | handle, purpose, message | signature |
| `verify_projection` | aethel-sdk `verify_with_purpose` (ML-DSA-65) plus a shape and context-binding check | projection, context, signature, public key or handle | valid or invalid, reason, checks that ran |
| `sealed_box_encrypt` | pqc-kem `aead_wrap::seal_xwing` (X-Wing, XChaCha20-Poly1305) | recipient handle or X-Wing public key, message | sealed box |
| `sealed_box_decrypt` | pqc-kem `aead_wrap::open_xwing` | handle, sealed box | plaintext only |
| `delegate` | aethel-auth `Delegation` and `Bounds`, signed under `aethel-auth/delegation/v1` | owner handle, agent handle or key, audience, actions, optional amount ceiling, lifetime | signed delegation |
| `verify_delegation` | aethel-auth `authorise` | delegation, audience, action, amount, owner, agent | authorised or refused with reason, obligations |

Binary values are base64url without padding. Every result, including every refusal, carries the label above, the algorithm and parameter set, and the limitation notes that apply.

Identity, projection and signing run inside the pinned aethel:core component embedded in aethel-sdk, loaded once at start. The server checks the component's declared SHA-256 against the computed one at start and refuses to start if they differ. Sealed boxes and delegations are native Rust.

## Limitations

| Limitation | What it means |
|---|---|
| Memory only | Keys are lost when the server exits. |
| Timing | PLP sampling and signing are not yet timing-tested; use on development machines with test keys. |
| Context hashing | A context is hashed to 32 bytes with SHA3-256 under the label `0x307-mcp/context/v1` before it reaches aethel-core, because aethel-core 0.7.x truncates or zero-pads contexts to 32 bytes. Contexts that share their first 32 bytes, or differ by trailing zeros, would otherwise be the same context. |
| No PLP proof | aethel-sdk 0.9.2 does not wrap `prove` or `plp-verify`. `verify_projection` checks the projection's shape, its binding to the context, and an ML-DSA-65 signature over it under `PLP_PRESENT_V1`. It does not check the zero-knowledge ownership proof. |
| KEM | Sealed boxes use X-Wing only. There is no hybrid v1 KEM and no raw encapsulate or decapsulate tool. |
| Scope | No SAAP or selective disclosure. Delegations are version 1 (no named approvers) and revocation is not exposed. |

## Tests and checks

`cargo test` spawns the built binary and speaks MCP over stdio. It covers a round trip through every tool, a no-secrets scan of every output (with a planted leak the scanner must catch), the context-hash rule (with an unhashed aethel-core control), and the label on every result. The debug-only test hooks are compiled out of release builds. Set `AETHEL_MCP_BIN` to run the suite against another binary, such as one installed with `cargo install`.

Also run `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` and `cargo deny check`.
