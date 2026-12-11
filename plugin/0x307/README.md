# 0x307 plugin for Claude

Lets developers try the published 0x307 post-quantum crates (aethel-sdk, aethel-auth, pqc-kem) from inside Claude. The plugin adds a local MCP server with nine tools and a skill that tells Claude how to use them.

**development use; AI-reviewed, fuzzed, scanned; not a third-party audit**

Use it on a development machine with test keys. It is a way to try the crates, not a place to keep real keys.

The tools are cryptography, not cryptocurrency. The plugin has no payments, no wallets, no transfers and no chain access.

## What this plugin runs

- One local program, `aethel-mcp`, started over stdio by Claude with `npx -y @0x307/aethel-mcp@0.3.0`.
- npm downloads that exact version, a small launcher plus a prebuilt binary for your platform (Windows x64 or Linux x64; macOS binaries are not published yet, see Platforms), the first time it runs. After that it runs from npm's cache.
- The server makes no network requests of its own. It does not phone home, collect telemetry or fetch instructions. The only download is the one npm makes to install the package.
- Keys are created and held in the server's memory only. Nothing is written to disk, and every key is gone when the server exits.
- Nothing leaves your machine. Tools return handles and public material; no tool takes or returns a private key, a seed or a raw shared secret.
- Needs Node.js 18 or newer for `npx`. To run from source instead, install Rust 1.95 or newer and `cargo install aethel-mcp`, then change `.mcp.json` to run `aethel-mcp`.

## Tools

`identity_info`, `create_identity`, `project_identity`, `sign_with_purpose`, `verify_projection`, `sealed_box_encrypt`, `sealed_box_decrypt`, `delegate`, `verify_delegation`. The repository README has the table of what each one takes and returns, and the limitations.

## Example prompts

1. "Call identity_info and tell me which crate versions and algorithms this server uses, and what it does not check."
2. "Create an identity and project it at the context `login:demo-app`. Verify the projection with its proof at `login:demo-app`, then at `other.example`. Then sign the projection under `PLP_PRESENT_V1` and verify the proof and the signature together."
3. "Create two identities, seal the message `meet at noon` to the second one, then open the sealed box with it. Then try to open it with the first identity and show me the refusal."
4. "Create an owner and an agent. Delegate to the agent the action `read` for audience `docs.example.test` with an amount ceiling of 10, valid for one hour, then check that the agent is authorised to read with amount 5 and refused with amount 50."

## Support and privacy

- Support: https://github.com/0x307/aethel-mcp/issues
- Privacy: https://github.com/0x307/aethel-mcp/blob/main/PRIVACY.md (the plugin collects no data and makes no network requests)

## License

Apache-2.0. See `LICENSE`.

## Platforms

- **Windows x64:** tested.
- **Linux x64 (glibc):** tested.
- **macOS (Apple Silicon and Intel):** not published yet, because we have no macOS build machine. You can build from source with `cargo install aethel-mcp` (Rust 1.95 or newer). We are looking for a volunteer to test on macOS: please open an issue at https://github.com/0x307/aethel-mcp/issues.
