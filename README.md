# aethel-mcp

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

A local MCP server that lets developers try the published 0x307 crates from inside Claude. Claude launches it over stdio and the tools appear in the conversation.

**development use; AI-reviewed, fuzzed, scanned; not a third-party audit**

Use it on a development machine with test keys. It is a way to try the crates, not a place to keep real keys.

`aethel-mcp` is a working name. The name lives in `Cargo.toml` (package and binary), `plugin/0x307/.mcp.json`, `npm/` (the `@0x307/aethel-mcp` launcher and its platform packages) and this file.

## Keys last only while the server runs

The server generates keys and holds them in process memory behind a small `KeyStore` trait. Nothing is written to disk and there is no key file format. When the server exits, every handle stops working. Persistent keys will come from the aethel-keys crate once it is published, behind the same trait.

Tools take and return an opaque handle (for example `key-3f9a1c0b7d42`) plus public material. No tool accepts a seed, phrase or private key, and none returns a private key, a seed or a raw KEM shared secret.

## What this plugin runs

- One local program, `aethel-mcp`, started over stdio by Claude with `npx -y @0x307/aethel-mcp@0.3.0`.
- npm downloads that exact version, a small launcher plus a prebuilt binary for your platform (Windows x64 or Linux x64; macOS binaries are not published yet, see Platforms), the first time it runs.
- The server makes no network requests of its own. The only download is the one npm makes to install the package.
- Keys are in memory only, and nothing leaves your machine.
- The tools are cryptography, not cryptocurrency. There are no payments, wallets or transfers.

## Install

### npm (one line, Node.js 18 or newer)

```
claude mcp add 0x307 -- npx -y @0x307/aethel-mcp@0.3.0
```

npm installs the launcher and the binary for your platform (Windows x64 or Linux x64) the first time it runs. In a session, ask Claude to call `identity_info`.

### Prebuilt binary (Windows x64, Linux x64)

1. Download the file for your platform and `SHA256SUMS` from the [latest release](https://github.com/0x307/aethel-mcp/releases/latest), and check the file against `SHA256SUMS`. On Linux, `chmod +x` it.
2. Add it to Claude Code:

   ```
   claude mcp add 0x307 -- <path to the binary>
   ```

3. In a session, ask Claude to call `identity_info`.

Other MCP clients take the same binary as a stdio server with no arguments.

### From crates.io

Needs Rust 1.95 or newer, because aethel-sdk embeds a WebAssembly runtime. This is also the route for macOS until there is a macOS binary.

```
cargo install aethel-mcp
claude mcp add 0x307 -- aethel-mcp
```

### Claude plugin

The plugin runs the server with `npx -y @0x307/aethel-mcp@0.3.0`, so there is no separate install step (it needs Node.js 18 or newer). From a clone of this repository, add the plugin folder as a local marketplace and install the plugin:

```
claude plugin marketplace add ./plugin
claude plugin install 0x307@0x307-plugins
```

To have the plugin run a binary you installed instead, change `plugin/0x307/.mcp.json` to `"command": "aethel-mcp"` with `"args": []`, so Claude runs the binary on your `PATH` (`~/.cargo/bin`).

## Example prompts

1. "Call identity_info and tell me which crate versions and algorithms this server uses, and what it does not check."
2. "Create an identity and project it at the context `login:demo-app`. Verify the projection with its proof at `login:demo-app`, then at `other.example`. Then sign the projection under `PLP_PRESENT_V1` and verify the proof and the signature together."
3. "Create two identities, seal the message `meet at noon` to the second one, then open the sealed box with it. Then try to open it with the first identity and show me the refusal."
4. "Create an owner and an agent. Delegate to the agent the action `read` for audience `docs.example.test` with an amount ceiling of 10, valid for one hour, then check that the agent is authorised to read with amount 5 and refused with amount 50."

## Support and privacy

- Support: https://github.com/0x307/aethel-mcp/issues
- Privacy: [PRIVACY.md](PRIVACY.md) (the server collects no data and makes no network requests)

## Tools

| Tool | Crate and primitive | Takes | Returns |
|---|---|---|---|
| `identity_info` | aethel-sdk artifact check, all crates | nothing | versions, algorithms, component SHA-256 (declared and computed), purposes, context rule, limitations |
| `create_identity` | aethel-sdk `Identity::generate` (ML-DSA-65 and PLP seed inside the embedded component); pqc-kem `XWingKeypair` | nothing | handle, public key (Multikey), fingerprint, X-Wing public key |
| `project_identity` | aethel-sdk `Identity::project_and_prove_at` (PLP projection and zero-knowledge ownership proof) | handle, context | projection (`aethel-plp-2` wire form), proof, tau, salt |
| `sign_with_purpose` | aethel-sdk `Identity::sign_with_purpose` (ML-DSA-65, FIPS 204 context) | handle, purpose, message | signature |
| `verify_projection` | aethel-sdk `verify_projection_proof` (PLP) and/or `verify_with_purpose` (ML-DSA-65), plus a shape and context-binding check | projection, context, and a proof, a signature with a public key or handle, or both | valid or invalid, reason, checks that ran |
| `sealed_box_encrypt` | pqc-kem `aead_wrap::seal_xwing` (X-Wing, XChaCha20-Poly1305) | recipient handle or X-Wing public key, message | sealed box |
| `sealed_box_decrypt` | pqc-kem `aead_wrap::open_xwing` | handle, sealed box | plaintext only |
| `delegate` | aethel-auth `Delegation` and `Bounds`, signed under `aethel-auth/delegation/v1` | owner handle, agent handle or key, audience, actions, optional amount ceiling, lifetime | signed delegation |
| `verify_delegation` | aethel-auth `authorise` | delegation, audience, action, amount, owner, agent | authorised or refused with reason, obligations |

Binary values are base64url without padding. Projections, proofs and signatures also come back with a short reference (`projection_ref`, `proof_ref`, `signature_ref`) that `sign_with_purpose` and `verify_projection` accept in place of the value, so a model does not have to copy a 12,000-character proof between calls. References are held in memory for the most recent 256 values. Every result, including every refusal, carries the label above, the algorithm and parameter set, and the limitation notes that apply.

Identity, projection and signing run inside the pinned aethel:core component embedded in aethel-sdk, loaded once at start. The server checks the component's declared SHA-256 against the computed one at start and refuses to start if they differ. Sealed boxes and delegations are native Rust.

## Limitations

| Limitation | What it means |
|---|---|
| Memory only | Keys are lost when the server exits. |
| Timing | PLP sampling and signing are not yet timing-tested; use on development machines with test keys. |
| Contexts | The context string's bytes reach the library unchanged. aethel-core hashes all of them into the 32-byte context tag, so your own code can verify a projection with the same string. Projections and proofs from 0.2.0 and earlier do not verify in 0.3.0. |
| What the proof says | The PLP zero-knowledge proof shows that whoever made the projection holds the master secret behind it, at this context. A projection is unlinkable to the identity's public key by design, so the proof alone does not say which public key is behind it. To bind a projection to a public key, also check an ML-DSA-65 signature over it under `PLP_PRESENT_V1`. |
| KEM | Sealed boxes use X-Wing only. There is no hybrid v1 KEM and no raw encapsulate or decapsulate tool. |
| Scope | No SAAP or selective disclosure. Delegations are version 1 (no named approvers) and revocation is not exposed. |

## Tests and checks

`cargo test` spawns the built binary and speaks MCP over stdio. It covers a round trip through every tool, a no-secrets scan of every output (with a planted leak the scanner must catch), the context rule (including that the SDK verifies a tool proof with the same context string), and the label on every result. The debug-only test hooks are compiled out of release builds. Set `AETHEL_MCP_BIN` to run the suite against another binary, such as one installed with `cargo install`.

Also run `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` and `cargo deny check`.

## npm packages

The plugin runs the server from npm. `npm/aethel-mcp` is the main package `@0x307/aethel-mcp`: a plain Node launcher (`bin/aethel-mcp.js`) that finds the binary in a platform package, `@0x307/aethel-mcp-win32-x64` or `@0x307/aethel-mcp-linux-x64`, which it lists as optional dependencies pinned to the same exact version. The crate version in `Cargo.toml` is the only version; `node scripts/npm-check-versions.mjs` checks that every package, pin and the plugin agree. Binaries are never committed: build one (`cargo build --release`, or `scripts/build-macos.sh` and `scripts/build-linux.sh` on those systems), stage it with `node scripts/npm-stage.mjs <binary> <platform>`, then `npm pack` each package folder. The macOS packages wait in `npm/platforms-pending/` until a macOS build exists; move a folder back to `npm/platforms/` and add it to the launcher table and `optionalDependencies` to publish it.

## Platforms

- **Windows x64:** tested.
- **Linux x64 (glibc):** tested.
- **macOS (Apple Silicon and Intel):** not published yet, because we have no macOS build machine. You can build from source with `cargo install aethel-mcp` (Rust 1.95 or newer). We are looking for a volunteer to test on macOS: please open an issue at https://github.com/0x307/aethel-mcp/issues.
